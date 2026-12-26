function createOwnerPlanOriginalDataConsumer(T,I){
"use strict";
const PINS={math:"96ee9bb667c7ac7162e8863df6148e9b4e6ed711",parent_reader:"8a4c3b4906054ef164db7195bc8293f511dec778",framer:"0f879ed57f82fa17e40e4167be38ae6d8a8f9582",jssha:"65dc584be7ff14356dd2a9936c37605141b28283",driver:"dab1e3e402de537571305db146d8e33cf0cf4cfa",subject:"6f56daa113db592d98b91c9c7f231cd2f74d6fdb",vm:"7704818d957f205892305e6d6560899382b31ce8",fixture:"ce01b45adefa8fa152535238cdde83d8309fc822",abi:"777e2ebde728dbf5ac8c202004c4c65090555d00"};
const assert=(v,s)=>{if(!v)throw Error("owner-plan-data: "+s);};
assert(T&&Object.keys(T).length===Object.keys(PINS).length,"exact complete material role count");
for(const[role,pin]of Object.entries(PINS))assert(typeof T[role]==="string"&&I.gitBlob(T[role])===pin,"fixed complete public material "+role);
const M=eval("("+T.math+")")(I),need=M.need,same=M.same,shape=M.shape,N=M.integer,U64=(1n<<64n)-1n;
const COUNTERS=["parses","calls","returns","instructions","blocks","internal_calls","loads","stores","loans_started","loans_ended"],RESULT=["return","active_loans_final","instructions","blocks","loads","stores","memory_events","loan_events","block_visits","active_frames_max","loans_started","loans_ended","instruction_fuel","block_fuel","root_lengths"],ENTRY="native_task_aggregate_selected_frame_v1",CONSTRUCTOR="native_task_aggregate_selected_request_v1",PLAN="native_task_owner_selected_plan_v1",MAX_LINE=6971989;
const helperSpans={};
function whole(name,next){
 const marker=" function "+name+"(",at=T.parent_reader.indexOf(marker),end=T.parent_reader.indexOf("\n function "+next+"(",at);
 assert(at>=0&&end>at&&T.parent_reader.indexOf(marker,at+marker.length)<0,"one complete preserved data helper "+name);
 const text=T.parent_reader.slice(at,end);helperSpans[name]=I.identity(text);return text;
}
const exactCounters=eval("("+whole("exactCounters","readLine")+")");
const readLine=eval("("+whole("readLine","dataObject")+")");
const dataObject=eval("("+whole("dataObject","operationCensus")+")");
const operationCensus=eval("("+whole("operationCensus","verifyReturned")+")");
const verifyReturned=eval("("+whole("verifyReturned","task")+")");
const program=M.staticProgram(T.subject),fixture=JSON.parse(T.fixture),abi=JSON.parse(T.abi);
function W(b,o){assert(o>=0&&o+8<=b.length,"complete data word");let v=0n;for(let j=7;j>=0;j--)v=v*256n+BigInt(b[o+j]);return v;}
const SHAPE="18446744073709551594",INVALID="18446744073709551611",PENDING="18446744073709551605",MAGIC=3544425563450458440n;
function relation(a,r){
 const no=(status,stage)=>({return_u64:status,kind:"REFUSE",stage,frame_prefix:0,frame_offset:null});
 if(a.length!==1960||r.length!==304)return no(SHAPE,"shape");
 const parent=M.reference({authority_hex:M.hex(a),request_hex:M.hex(r),output_hex:"00".repeat(1960)},"native_task_aggregate_owner_check_v1");
 if(parent.status_u64!=="0")return no(INVALID,"aggregate");
 if(W(r,0)!==MAGIC||W(r,8)!==1n||W(r,128)!==0n||W(r,136)!==0n)return no(SHAPE,"format");
 const slot=W(a,24),p=slot===0n,t=p?192:256,o=p?1040:1424,fo=p?320:480;
 if(slot>=2n||W(a,56)!==slot||W(a,t+40)!==1n||W(a,o+8)!==2n||W(a,o+48)===0n)return no(PENDING,"selected");
 const fields=[[16,W(a,16)],[24,W(a,656)],[32,slot],[40,W(a,t)],[48,W(a,t+8)],[56,W(a,o+40)],[64,W(a,o+48)],[72,W(a,1744)],[80,W(a,1744)+BigInt(fo)],[88,W(a,p?1752:1760)],[96,W(a,t+48)],[104,W(a,o+56)],[112,W(a,o+64)],[120,W(a,o+72)]];
 const byOffset=new Map(fields),groups=[[16,24,32,72],[40,48,56,64],[88,96,104,112],[120,80]];
 for(let g=0;g<groups.length;g++)if(groups[g].some(q=>W(r,q)!==byOffset.get(q)))return{...no(PENDING,"identity"),identity_group:g};
 for(let j=0;j<160;j++)if(r[144+j]!==a[fo+j])return{return_u64:PENDING,kind:"REFUSE",stage:"frame",frame_prefix:j+1,frame_offset:fo};
 return{return_u64:(W(a,1744)+BigInt(fo)).toString(),kind:"FRAME_ADDRESS",stage:"address",frame_prefix:160,frame_offset:fo};
}
function id3(v){return{bytes:v.bytes,sha256:v.sha256,git_blob:v.git_blob};}


assert(fixture.schema==="heptakernel.task-owner-selected-plan-cases.v1"&&fixture.status==="PLANNED_SOURCE_NOT_EXECUTED"&&fixture.subject_executed===false&&fixture.cases.length===338,"all338 frozen owner-plan inputs");
assert(abi.source_identity.git_blob===PINS.subject&&abi.finite_data.cases.git_blob===PINS.fixture&&abi.consumer_boundary.frozen_parent_vm===PINS.vm&&abi.bounds.instruction_fuel===65536&&abi.bounds.block_fuel===8192,"exact owner-plan source and ABI closure");
assert(same(abi.export.parameter_type_ids,[6,6,7])&&abi.export.physical_words===6&&abi.export.effect_mask===14&&abi.export.name===PLAN,"complete A1960/B464/O304 ABI");
const FIELD_SOURCES=[null,null,[16,16],[656,656],[24,24],[192,256],[200,264],[1080,1464],[1088,1472],[1744,1744],null,[1752,1760],[240,304],[1096,1480],[1104,1488],[1112,1496],null,null];
function requestBytes(a){
 const slot=W(a,24);assert(slot===0n||slot===1n,"independent selected slot");
 const s=Number(slot),frame=320+160*s,address=W(a,1744)+BigInt(frame);assert(address<=U64,"independent numeric address has no wrap");
 const words=FIELD_SOURCES.map((x,j)=>x?W(a,x[s]):j===0?MAGIC:j===1?1n:j===10?address:0n),out=[];
 for(const x of words){assert(x>=0n&&x<=U64,"entire request word");for(let j=0;j<8;j++)out.push(Number((x>>BigInt(8*j))&255n));}
 out.push(...a.slice(frame,frame+160));assert(out.length===304,"complete304 independent request");
 return{output:out,address:address.toString(),frame};
}
function constructorRelation(a,out,layout){
 const overlap=!!(layout&&layout.same_backing&&a.length&&out.length&&layout.authority_offset<layout.output_offset+out.length&&layout.output_offset<layout.authority_offset+a.length);
 if(layout&&layout.output_readonly||overlap)return{kind:"ARGUMENT_REFUSAL",stage:"admission",return_u64:null,output:out.slice(),stores:0,gate_return_u64:null,error:layout.output_readonly?"mutable public backing permission":"runtime exclusive roots overlap"};
 const no=(r,stage)=>({kind:"REFUSE",stage,return_u64:r,output:out.slice(),stores:0,gate_return_u64:null,error:null});
 if(a.length!==1960||out.length!==304)return no(SHAPE,"shape");
 const p=M.reference({authority_hex:M.hex(a),request_hex:"00".repeat(304),output_hex:"00".repeat(1960)},"native_task_aggregate_owner_check_v1");
 if(p.status_u64!=="0")return no(INVALID,"aggregate");
 const slot=W(a,24),parent=slot===0n,t=parent?192:256,o=parent?1040:1424;
 if(slot>=2n||W(a,56)!==slot||W(a,t+40)!==1n||W(a,o+8)!==2n||W(a,o+48)===0n)return no(PENDING,"selected");
 const r=requestBytes(a);return{kind:"REQUEST_READY",stage:"ready",return_u64:r.address,output:r.output,stores:304,gate_return_u64:r.address,error:null,frame:r.frame};
}
const STALE="18446744073709551500",EXHAUSTED="18446744073709551541",PLAN_MAGIC=3552848952062857032n,CEILING=1073741824n;
function geometryRelation(b){
 const cells=[W(b,48),W(b,56),W(b,64)],frames=[W(b,88),W(b,96)],tops=[W(b,104),W(b,112)];
 const path=["start"],no=()=>({ok:false,path:path.concat("no")});
 if(cells.some(x=>x===0n||x>=CEILING||(x&7n)!==0n)||new Set(cells.map(String)).size!==3)return no();
 path.push("windows");
 const window=(f,t)=>t>16376n&&t<=CEILING&&(t&7n)===0n&&f>0n&&(f&7n)===0n&&f>=t-16376n&&f+160n<=t;
 if(!window(frames[0],tops[0])||!window(frames[1],tops[1])||!(tops[0]<=tops[1]-16376n||tops[1]<=tops[0]-16376n))return no();
 for(let j=0;j<3;j++){path.push("cell"+j);if(tops.some(t=>!(cells[j]+8n<=t-16376n||cells[j]>=t)))return no();}
 path.push("slots");
 const logical=[W(b,72),W(b,80)],active=Number(W(b,16)&1n),target=1-active,observed=[W(b,120),W(b,128)];
 if(logical.some(x=>x>1n)||logical[0]===logical[1]||observed[active]!==0n||observed[target]!==frames[target])return no();
 return{ok:true,path:path.concat("yes"),active,target,physical:frames[target],cell:cells[target+1]};
}
function rawRequestRelation(a,b){
 const slot=W(a,24),path=["start"],no=(word,framePrefix=0,frameOffset=null)=>({ok:false,path:path.concat("no"),word,frame_prefix:framePrefix,frame_offset:frameOffset});
 if(slot>=2n)return no(-1);
 const s=Number(slot),frame=320+160*s,address=(W(a,1744)+BigInt(frame))&U64;
 const words=FIELD_SOURCES.map((x,j)=>x?W(a,x[s]):j===0?MAGIC:j===1?1n:j===10?address:0n);
 for(let j=0;j<18;j++){path.push("w"+j);if(W(b,160+8*j)!==words[j])return no(j);}
 path.push("frame");
 for(let j=0;j<160;j++)if(b[304+j]!==a[frame+j])return{ok:false,path,word:null,frame_prefix:j+1,frame_offset:frame};
 return{ok:true,path,word:null,frame_prefix:160,frame_offset:frame};
}
function planRelation(a,b,out,layout){
 const shared=!!(layout&&Object.hasOwn(layout,"backing_image")),readonly=!!(layout&&layout.output_readonly);
 const overlap=shared&&["authority","binding"].some(name=>{const x=layout[name],o=layout.output;return x.length>0&&o.length>0&&x.offset<o.offset+o.length&&o.offset<x.offset+x.length;});
 const no=(code,stage,extra={})=>({kind:"REFUSE",stage,return_u64:code,output:out.slice(),stores:0,logical_frame_u64:null,error:null,path,geometry:null,request:null,constructor:null,...extra});
 const path=["start"];
 if(readonly||overlap)return{...no(null,"admission"),kind:"ARGUMENT_REFUSAL",path:[],error:readonly?"mutable public backing permission":"runtime exclusive roots overlap"};
 if(a.length!==1960||b.length!==464||out.length!==304)return no(SHAPE,"shape-length");
 path.push("header");
 if(W(b,0)!==PLAN_MAGIC||W(b,8)!==1n||W(b,144)!==0n||W(b,152)!==0n)return no(SHAPE,"header");
 path.push("epoch");const prior=W(b,16),epoch=W(b,32);
 if(prior!==W(b,24)||epoch!==W(b,40)||epoch===0n)return no(STALE,"epoch");
 path.push("room");if(prior>U64-2n)return no(EXHAUSTED,"room");
 path.push("next");if(W(b,136)!==prior+1n)return no(SHAPE,"next");
 path.push("geometry");const geometry=geometryRelation(b);if(!geometry.ok)return no(SHAPE,"geometry",{geometry});
 path.push("mapping");const selected=W(a,24);
 if(W(b,72+8*geometry.target)!==selected)return no(STALE,"mapping",{geometry});
 path.push("request");const request=rawRequestRelation(a,b);if(!request.ok)return no(STALE,"request",{geometry,request});
 path.push("construct");const constructor=constructorRelation(a,out,null);
 if(constructor.kind!=="REQUEST_READY")return no(constructor.return_u64,"construct",{geometry,request,constructor});
 assert(same(constructor.output,b.slice(160,464)),"constructor output equals every byte of previously checked binding request");
 return{kind:"OWNER_HANDOFF_PLAN",stage:"ready",return_u64:geometry.physical.toString(),output:constructor.output,stores:304,
  logical_frame_u64:constructor.gate_return_u64,error:null,path,geometry,request,constructor,
  active_physical_slot:geometry.active,target_physical_slot:geometry.target,selected_logical_slot:selected.toString(),
  prior_generation:prior.toString(),next_generation:(prior+1n).toString(),binding_epoch:epoch.toString(),slot_cell_u64:geometry.cell.toString()};
}
const images={},referenced=new Set(),cases=[],attempts=[],ids=new Set(),expectedCounts={OWNER_HANDOFF_PLAN:0,REFUSE:0,ARGUMENT_REFUSAL:0};
assert(Object.keys(fixture.images).length===465,"all465 complete factored images");
for(const[key,image]of Object.entries(fixture.images)){
 shape(image,["hex","hex_text_identity","raw_bytes"],"exact immutable image");
 assert(Number.isSafeInteger(image.raw_bytes)&&image.raw_bytes>=0&&image.raw_bytes<=2800&&typeof image.hex==="string"&&/^[0-9a-f]*$/.test(image.hex)&&image.hex.length===2*image.raw_bytes,"entire bounded original hex image");
 assert(image.hex_text_identity.git_blob===key&&same(I.identity(image.hex),image.hex_text_identity),"hash original ASCII hex image");
 images[key]=M.bytes(image.hex);
}
for(const[cid,row]of fixture.cases.entries()){
 shape(row,["id","input","expected","origin"],"unchanged frozen case without an authored ordinal");
 assert(typeof row.id==="string"&&!ids.has(row.id),"unique immutable case identity");ids.add(row.id);
 shape(row.input,["authority_image","binding_image","output_image","layout"],"three complete image references");
 const roots={};for(const[name,cap]of [["authority",1961],["binding",465],["output",305]]){const key=row.input[name+"_image"];assert(typeof key==="string"&&Object.hasOwn(images,key),"exact original image ref");referenced.add(key);roots[name]=images[key];assert(roots[name].length<=cap,"complete caller extent "+name);}
 const layout=row.input.layout,shared=!!(layout&&Object.hasOwn(layout,"backing_image"));let sharedBytes=null;
 if(shared){
  shape(layout,["authority","binding","output","backing_image"],"complete shared three-view layout");
  assert(Object.hasOwn(images,layout.backing_image),"complete original shared backing image");referenced.add(layout.backing_image);sharedBytes=images[layout.backing_image];
  for(const name of["authority","binding","output"]){const v=layout[name];shape(v,["backing","offset","length"],"complete supplied view");assert(v.backing==="shared"&&Number.isSafeInteger(v.offset)&&v.offset>=0&&v.length===roots[name].length&&v.offset+v.length<=sharedBytes.length&&same(sharedBytes.slice(v.offset,v.offset+v.length),roots[name]),"coherent full shared source root");}
 }else if(layout!==null){
  shape(layout,["authority","binding","output","output_readonly"],"complete separate readonly-output layout");assert(layout.output_readonly===true,"explicit readonly output");
  for(const[name,k]of [["authority","A"],["binding","B"],["output","O"]])assert(same(layout[name],{backing:k,offset:0,length:roots[name].length}),"separate original supplied capability");
 }
 const expected=planRelation(roots.authority,roots.binding,roots.output,layout),ready=expected.kind==="OWNER_HANDOFF_PLAN";
 const common=["kind","return_u64","reason","output_hex","authority_unchanged","binding_unchanged","stores","physical_transition_proved"],success=["logical_frame_u64","slot_cell_u64","active_physical_slot","target_physical_slot","selected_logical_slot","prior_generation","next_generation","binding_epoch"];
 shape(row.expected,ready?common.concat(success):common,"complete frozen plan expectation");
 assert(row.expected.kind===expected.kind&&row.expected.return_u64===expected.return_u64&&row.expected.output_hex===M.hex(expected.output)&&row.expected.stores===expected.stores&&row.expected.authority_unchanged===true&&row.expected.binding_unchanged===true&&row.expected.physical_transition_proved===false&&typeof row.expected.reason==="string","independent complete plan relation matches frozen case "+cid);
 if(ready)for(const key of success)assert(row.expected[key]===expected[key],"independent physical/logical/generation field "+cid+"/"+key);
 const c={ordinal:cid,id:row.id,roots,layout,sharedBytes,expected};cases.push(c);expectedCounts[expected.kind]++;attempts.push({phase:"plan",case:c});
 if(ready){const g={ordinal:cid,id:row.id+"/gate",roots:{authority:roots.authority,request:expected.output},base_case:c};g.expected=relation(g.roots.authority,g.roots.request);assert(g.expected.kind==="FRAME_ADDRESS"&&g.expected.return_u64===expected.logical_frame_u64,"separate logical gate postcondition; not physical planner return");attempts.push({phase:"gate",case:g});}
}
assert(referenced.size===465&&same(expectedCounts,{OWNER_HANDOFF_PLAN:71,REFUSE:262,ARGUMENT_REFUSAL:5})&&attempts.length===409,"complete338 finite plans and interleaved71 gates");
assert(same(fixture.counts,{argument_refusals:5,cases:338,ordinary_refusals:262,planned_returned_calls:333,planned_store_bytes:21584,raw_images:465,ready:71}),"frozen counts independently reconstructed");

function closure(entry){const seen=new Set(),todo=[entry];while(todo.length){const fn=todo.pop();if(seen.has(fn))continue;seen.add(fn);assert(program.functions[fn],"exact source callee");for(const b of Object.values(program.functions[fn].blocks))for(const ins of b.instructions)if(ins.op==="call")todo.push(ins.target);}return seen;}
const reachable=closure(ENTRY),ctorReachable=closure(CONSTRUCTOR),planReachable=closure(PLAN);
for(const fn of reachable)for(const b of Object.values(program.functions[fn].blocks))for(const ins of b.instructions)assert(!["store","copy_range","fill_range"].includes(ins.op),"complete unchanged gate closure readonly");
assert(!ctorReachable.has(ENTRY)&&!ctorReachable.has("asr_frame_equal")&&!planReachable.has(ENTRY)&&Object.keys(program.functions).length===26,"planner and gate are independent entries within four frames");
const GATE_BOUNDS={fuel:65536,block_fuel:8192,instructions:27106,blocks:1267},PLAN_BOUNDS={fuel:65536,block_fuel:8192,instructions:32917,blocks:1728};
const SCOPE={
 proved:"Complete frozen338 A1960/B464/O304 caller cases and independent admission, old-generation, physical-slot/window, full304 request and original aggregate mathematics;409 mixed rows in exact order; full original backings/capabilities;71 complete304-byte writes and separate logical gate postconditions;5 pre-entry errors without contexts or charges; recorded live byte values, complete568-event write suffix, binding-request/ledger loans, frame comparison and source block/call charges.",
 not_proved:"Complete preflight source-load order or chronology across separate memory and loan lists; protected physical origin, authenticated or nonrecycled owner epochs, physical park/take/CAS or rollback, real16-byte IRQ interface compatibility, actual TLS installation, hardware/native/guest state or dispatch authority. Aligned8-byte data acceptance is not a claim about the real16-byte interface. Exceptions without a context receive no fabricated memory or loan events.",
 actual_inputs:"Actual report and two actual original raw metadata pairs remain explicit independent inputs. This frozen source contains no actual raw result."
};
function at(n){assert(Number.isSafeInteger(n)&&n>=0&&n<409,"fixed global attempt ordinal");return attempts[n];}
function guardLayout(c){
 const gate=!!c.base_case,base=gate?c.base_case:c,names=["authority","binding","output"],shared=!!(base.layout&&Object.hasOwn(base.layout,"backing_image")),outReadonly=!!(base.layout&&base.layout.output_readonly);
 const allViews=[],physical=[];
 if(shared){const p=16+base.ordinal%8;physical.push([...Array(p).fill(165),...base.sharedBytes,...Array(17).fill(213)]);
  for(let j=0;j<3;j++)allViews.push({backing:0,offset:p+base.layout[names[j]].offset,length:base.roots[names[j]].length,readonly:j<2||outReadonly,mutable:j===2&&!outReadonly});
 }else for(let j=0;j<3;j++){const p=16+(base.ordinal+j)%8;physical.push([...Array(p).fill(160+j),...base.roots[names[j]],...Array(17).fill(208+j)]);
  allViews.push({backing:j,offset:p,length:base.roots[names[j]].length,readonly:j<2||outReadonly,mutable:j===2&&!outReadonly});}
 const before=physical.map(x=>x.slice()),after=physical.map(x=>x.slice());
 if(base.expected.kind==="OWNER_HANDOFF_PLAN"){const v=allViews[2];for(let k=0;k<304;k++)after[v.backing][v.offset+k]=base.expected.output[k];}
 const selected=gate?[0,2]:[0,1,2],physicalIds=[...new Set(selected.map(j=>allViews[j].backing))],views={},guards=[];
 for(let j=0;j<selected.length;j++){const original=allViews[selected[j]],v={...original,backing:physicalIds.indexOf(original.backing),readonly:gate||original.readonly,mutable:!gate&&original.mutable};views[j]=v;
  const prior=gate?after:before;guards.push({offset:v.offset,before_hex:M.hex(prior[original.backing]),after_hex:M.hex(after[original.backing])});}
 return{guards,views,backingHex:physicalIds.map(j=>M.hex((gate?after:before)[j])),expectedBackingHex:physicalIds.map(j=>M.hex(after[j])),
  suppliedViews:Object.entries(views).map(([j,v])=>({root:Number(j),backing_index:v.backing,offset:v.offset,length:v.length,readonly:v.readonly}))};
}
function checkBacking(c,r,plan){
 const g=guardLayout(c),n=plan?3:2;assert(Array.isArray(r.guards)&&r.guards.length===n,"every complete actual guarded backing");
 for(let j=0;j<n;j++){shape(r.guards[j],["offset","before_hex","after_hex"],"exact guard fields");N(r.guards[j].offset,8192,"guard offset");assert(same(r.guards[j],g.guards[j]),"full backing identity and exact driver guard bytes");}
 if(plan){assert(Array.isArray(r.views)&&r.views.length===3,"all three supplied capability views");for(let j=0;j<3;j++){shape(r.views[j],["root","backing_index","offset","length","readonly"],"exact view descriptor");for(const k of["root","backing_index","offset","length"])N(r.views[j][k],8192,"view integer");assert(same(r.views[j],g.suppliedViews[j]),"actual shared displacement and full readonly/mutable permissions");}}
 return g;
}
function constructorVisits(c,result){
 const seen={};for(const[k,v]of Object.entries(result.block_visits)){const fn=k.split(":")[0];assert(ctorReachable.has(fn),"constructor closure excludes unrelated functions");if(fn===CONSTRUCTOR){assert(v===1n,"nonloop constructor block visited once");seen[k.slice(CONSTRUCTOR.length+1)]=1;}}
 const want={start:1},e=c.expected;
 if(e.stage==="shape")want.shape=1;
 else if(e.stage==="aggregate"){const prefix=Array.from({length:9},(_,i)=>"c"+i).concat("ledger");let j=0;while(j<prefix.length&&Object.hasOwn(seen,prefix[j]))want[prefix[j++]]=1;assert(j>0,"original aggregate preflight starts");want.invalid=1;}
 else{for(let j=0;j<9;j++)want["c"+j]=1;want.ledger=1;want.selected=1;if(e.stage==="selected")want.pending=1;else{want.address=1;for(let j=0;j<18;j++)want["word"+j]=1;want.frame=1;}}
 assert(same(seen,want),"constructor complete branch prefix and exact successful suffix");
}

function frameLoads(c){
 const v=[];for(let j=0;j<c.expected.frame_prefix;j++)v.push(["asr_frame_equal",0,c.expected.frame_offset+j,c.roots.authority[c.expected.frame_offset+j]],["asr_frame_equal",1,144+j,c.roots.request[144+j]]);
 return v;
}
function frameCheck(c,result){
 const actual=result.loads.filter(x=>x[0]==="asr_frame_equal");
 assert(same(actual,frameLoads(c)),"complete independently derived frame comparison prefix");
 const visits={};for(const[k,v]of Object.entries(result.block_visits))if(k.startsWith("asr_frame_equal:"))visits[k.slice(16)]=v;
 const n=c.expected.frame_prefix,wanted=n?{start:1,loop:n+(c.expected.kind==="FRAME_ADDRESS"?1:0),byte:n,[c.expected.kind==="FRAME_ADDRESS"?"yes":"no"]:1}:{};
 assert(same(visits,wanted),"exact frame-loop block multiplicity from the first actual mismatch");
}
function gateVisits(c,result){
 const visits={};for(const[k,v]of Object.entries(result.block_visits)){
  const fn=k.split(":")[0];assert(reachable.has(fn),"visited readonly call closure");
  if(fn===ENTRY){assert(v===1n,"nonloop gate block visited exactly once");visits[k.slice(ENTRY.length+1)]=1;}
 }
 const e=c.expected,wanted={start:1};
 if(e.stage==="shape")wanted.shape=1;
 else if(e.stage==="aggregate"){
  const prefix=Array.from({length:9},(_,j)=>"c"+j).concat("ledger");
  let seen=0;while(seen<prefix.length&&Object.hasOwn(visits,prefix[seen])){wanted[prefix[seen]]=1;seen++;}
  assert(seen>=1,"invalid aggregate still records first original preflight");wanted.invalid=1;
 }else{
  for(let j=0;j<9;j++)wanted["c"+j]=1;wanted.ledger=1;wanted.request_format=1;
  if(e.stage==="format")wanted.shape=1;
  else{
   wanted.selected=1;
   if(e.stage!=="selected"){
    for(let j=0;j<=(e.stage==="identity"?e.identity_group:3);j++)wanted["identity"+j]=1;
    if(e.stage!=="identity")wanted.frame=1;
   }
   wanted[e.stage==="address"?"address":"pending"]=1;
  }
 }
 assert(same(visits,wanted),"new gate branch-prefix multiplicities agree with independent input relation");
}


function planVisits(c,result){
 const collect=fn=>{const out={};for(const[k,v]of Object.entries(result.block_visits))if(k.startsWith(fn+":")){assert(v===1n,"acyclic planner/helper block multiplicity");out[k.slice(fn.length+1)]=1;}return out;};
 for(const k of Object.keys(result.block_visits))assert(planReachable.has(k.split(":")[0]),"actual complete planner call closure");
 const e=c.expected,top=Object.fromEntries(e.path.map(x=>[x,1]));
 if(e.kind!=="OWNER_HANDOFF_PLAN"&&e.stage!=="construct")top[e.return_u64===SHAPE?"shape":e.return_u64===STALE?"stale":"exhausted"]=1;
 assert(same(collect(PLAN),top),"full planner branch prefix from independent original inputs");
 assert(same(collect("osp_geometry"),Object.fromEntries((e.geometry?.path||[]).map(x=>[x,1]))),"complete geometry branch prefix");
 const windowVisits={};for(const[k,v]of Object.entries(result.block_visits))if(k.startsWith("osp_window:"))windowVisits[k.slice(11)]=v;
 assert(same(windowVisits,e.geometry?.path.includes("windows")?{start:2}:{}),"two complete physical-window checks only when reached");
 assert(same(collect("osp_request_match"),Object.fromEntries((e.request?.path||[]).map(x=>[x,1]))),"all18 request-word checks and actual first mismatch prefix");
 const q=e.request,wantedLoads=[];
 if(q)for(let j=0;j<q.frame_prefix;j++)wantedLoads.push(["asr_frame_equal",0,q.frame_offset+j,c.roots.authority[q.frame_offset+j]],["asr_frame_equal",1,304+j,c.roots.binding[304+j]]);
 assert(same(result.loads.filter(x=>x[0]==="asr_frame_equal"),wantedLoads),"binding-request loan frame reads use root-relative B304, not standalone R144");
 const frameVisits={};for(const[k,v]of Object.entries(result.block_visits))if(k.startsWith("asr_frame_equal:"))frameVisits[k.slice(16)]=v;
 const n=q?.frame_prefix||0;assert(same(frameVisits,n?{start:1,loop:n+(q.ok?1:0),byte:n,[q.ok?"yes":"no"]:1}:{}),"exact full or first-mismatch request-frame comparison");
 if(e.constructor){
  const selected=Object.fromEntries(Object.entries(result.block_visits).filter(([k])=>ctorReachable.has(k.split(":")[0])));
  constructorVisits({...c,expected:e.constructor},{...result,block_visits:selected});
 }else assert(!Object.keys(result.block_visits).some(k=>k.startsWith(CONSTRUCTOR+":")||k.startsWith("tw_write:")),"pre-construction refusal never enters constructor/writer");
}
function checkPlanLoans(result,checked){
 const wanted=[];let id=0;
 for(const[owner,block,root,offset,length]of [[PLAN,"request",1,160,304],[CONSTRUCTOR,"ledger",0,640,128]]){
  const site=owner+":"+block,count=result.block_visits[site]||0n;assert(count===0n||count===1n,"acyclic exact source loan site");
  if(count){id++;wanted.push(["borrow.read_range",id,null,root,offset,length,site],["loan.end",id,site]);}
 }
 assert(checked.loans===BigInt(id)&&id<=2&&same(result.loan_events,wanted),"complete B request and A ledger loans, distinct root-relative ranges and ordered closure");
}

function suffixOf(c){
 const s=Number(W(c.roots.authority,24)),frame=320+160*s,events=[],loads=[],stores=[];
 for(let word=0;word<18;word++){
  const src=FIELD_SOURCES[word];if(src)for(let j=0;j<8;j++){const off=src[s]+j,b=c.roots.authority[off];events.push(["load",0,off,b]);loads.push(["gao_read",0,off,b]);}
  for(let j=0;j<8;j++){const off=8*word+j,b=c.expected.output[off];events.push(["store",2,off,b]);stores.push([2,off,b]);}
 }
 for(let j=0;j<160;j++){const b=c.roots.authority[frame+j];events.push(["load",0,frame+j,b],["store",2,144+j,b]);loads.push([CONSTRUCTOR,0,frame+j,b]);stores.push([2,144+j,b]);}
 assert(events.length===568&&loads.length===264&&stores.length===304,"complete independent successful suffix");
 return{events,loads,stores};
}
function checkWriteSuffix(c,result){
 const ready=c.expected.kind==="OWNER_HANDOFF_PLAN",want=ready?suffixOf(c):{stores:[]};
 assert(same(result.stores,want.stores),"exact ascending304 stores or zero ordinary-refusal stores");
 if(ready){
  const first=result.memory_events.findIndex(e=>e[0]==="store");assert(first>=0&&result.memory_events.slice(0,first).every(e=>e[0]==="load"),"all admission recorded reads precede first store");
  assert(same(result.memory_events.slice(first),want.events)&&same(result.loads.slice(-264),want.loads),"complete successful read/write interleaving and source-labelled load suffix");
 }else assert(result.memory_events.every(e=>e[0]==="load"),"ordinary refusal records no stores");
}
function inspectObservation(value,ordinal){
 const attempt=at(ordinal),c=attempt.case,plan=attempt.phase==="plan",v=dataObject(value);
 shape(v,["schema","phase","call_ordinal","returned","record"],"exact mixed call envelope");
 assert(v.schema==="heptakernel.task-owner-selected-plan-source.actual-call.v1"&&v.phase===attempt.phase&&v.call_ordinal===BigInt(ordinal),"fixed mixed row order and phase");
 const r=v.record,denied=plan&&c.expected.kind==="ARGUMENT_REFUSAL";
 assert(v.returned===!denied,"pre-entry exception is distinct from all ordinary returns");
 shape(r,denied?["ordinal","id","entry","views","guards","counter_delta","exception","failure_context_returned"]:plan?["ordinal","id","entry","views","guards","counter_delta","result"]:["ordinal","id","entry","guards","counter_delta","result"],"complete actual branch-specific record");
 assert(r.ordinal===BigInt(c.ordinal)&&r.id===c.id&&r.entry===(plan?PLAN:ENTRY),"fixed case identity and entry");
 const g=checkBacking(c,r,plan);let checked,check;
 if(denied){
  assert(r.failure_context_returned===false,"no fabricated failed context");shape(r.exception,["type","module","message","traceback"],"entire actual admission exception");
  assert(r.exception.type==="ValueError"&&r.exception.module==="builtins"&&r.exception.message===c.expected.error&&typeof r.exception.traceback==="string"&&r.exception.traceback.length<=32768&&r.exception.traceback.startsWith("Traceback (most recent call last):\n")&&r.exception.traceback.endsWith("ValueError: "+c.expected.error+"\n"),"exact admission exception and full traceback framing");
  exactCounters(r.counter_delta,"all pre-entry counter keys");assert(same(r.counter_delta,counterZero()),"pre-entry failure has zero call/access/loan charges");
  checked={delta:r.counter_delta,frames:0n,stores:0n,loads:0n,loans:0n};
  check={ordinal:BigInt(c.ordinal),id:c.id,entry:PLAN,kind:"ARGUMENT_REFUSAL",return_u64:null,context_returned:false,stores:0n,instructions:0n,blocks:0n,ordered_load_bytes:0n,observer_passed:true};
 }else{
  const result=r.result;shape(result,RESULT,"complete actual returned context");
  assert(Array.isArray(result.loads)&&result.loads.length<=(plan?4200:3536),"proved per-entry complete load bound");
  checked=verifyReturned(result,r.counter_delta,program,plan?PLAN:ENTRY,g.views,g.backingHex,g.expectedBackingHex,BigInt(c.expected.return_u64),plan?PLAN_BOUNDS:GATE_BOUNDS);
  assert(result.active_frames_max<=4n,"unchanged four-frame limit with separate gate entry");
  if(plan){
   planVisits(c,result);checkPlanLoans(result,checked);checkWriteSuffix(c,result);
   assert(result.loads.every(x=>x[1]===0n||x[1]===1n),"planner reads only immutable A/B roots and never output");
   check={ordinal:BigInt(c.ordinal),id:c.id,entry:PLAN,kind:c.expected.kind,return_u64:c.expected.return_u64,context_returned:true,complete_output:true,authority_unchanged:true,binding_unchanged:true,physical_transition_proved:false,logical_frame_u64:c.expected.logical_frame_u64,stores:checked.stores,instructions:r.counter_delta.instructions,blocks:r.counter_delta.blocks,ordered_load_bytes:checked.loads,complete_write_prefix:c.expected.kind==="OWNER_HANDOFF_PLAN",observer_passed:true};
  }else{
   assert(checked.loans===0n||checked.loans===1n,"one canonical gate ledger loan maximum");
   const wanted=checked.loans===0n?[]:[["borrow.read_range",1,null,0,640,128,ENTRY+":ledger"],["loan.end",1,ENTRY+":ledger"]];
   assert(same(result.loan_events,wanted),"complete original separate gate ledger loan");
   assert(result.stores.length===0,"separate gate remains readonly");gateVisits(c,result);frameCheck(c,result);
   check={ordinal:BigInt(c.ordinal),id:c.id,return_u64:c.expected.return_u64,kind:"FRAME_ADDRESS",complete_roots_unchanged:true,stores:0n,ordered_load_bytes:checked.loads,instructions:r.counter_delta.instructions,blocks:r.counter_delta.blocks,observer_passed:true};
  }
 }
 check.call_ordinal=BigInt(ordinal);check.phase=attempt.phase;
 return{check,counter_delta:checked.delta,frames:checked.frames,returned:!denied,phase:attempt.phase};
}
function inspectCheck(value,ordinal,summary){
 const v=dataObject(value),a=at(ordinal);assert(summary&&summary.phase===a.phase,"independently checked observation precedes check");
 shape(v,Object.keys(summary.check),"complete branch-specific original check");
 assert(v.call_ordinal===BigInt(ordinal)&&v.ordinal===BigInt(a.case.ordinal)&&v.id===a.case.id&&v.phase===a.phase&&v.observer_passed===true,"fixed check identity and order");
 if(v.return_u64!==null)assert(typeof v.return_u64==="string"&&/^(0|[1-9][0-9]*)$/.test(v.return_u64)&&BigInt(v.return_u64)<=U64,"full unsigned return string");
 for(const k of["ordinal","call_ordinal","stores","ordered_load_bytes","instructions","blocks"])N(v[k],65536,"exact check integer "+k);
 assert(same(v,summary.check),"every original check field matches independent observation");return v;
}

function completeIdentity(v,label){
 shape(v,["bytes","sha256","git_blob"],label);
 assert(Number.isSafeInteger(v.bytes)&&v.bytes>=0&&/^[0-9a-f]{64}$/.test(v.sha256)&&/^[0-9a-f]{40}$/.test(v.git_blob),label+" exact values");
 return v;
}
function counterZero(){return Object.fromEntries(COUNTERS.map(k=>[k,0n]));}


const makeFramer=eval("("+T.framer+")");
const JsSHA=(()=>{const module={exports:{}},exports=module.exports;eval(T.jssha);return module.exports;})();
assert(typeof JsSHA==="function","pinned incremental SHA implementation");


function inspectReport(reportText,reportIdentity){
 completeIdentity(reportIdentity,"entire original report identity");
 assert(typeof reportText==="string"&&reportText.endsWith("\n")&&same(id3(I.identity(reportText)),reportIdentity),"entire separately qualified report bytes");
 const rp=readLine(reportText.slice(0,-1)),r=rp.value;
 shape(r,["schema","status","last_stage","fatal_error","tests_run","errors","failures","error_details","failure_details","inputs","expected_counts","actual_attempts","actual_plan_attempts","actual_plan_returns","actual_gate_attempts","actual_gate_returns","observed_admission_refusals","actual_returns","observer_passes","attempt_summaries","synthetic_observer_rejections","counters","bounds","static_plan_bound","static_gate_bound","files","scope","observer_scope","failure_scope","physical_origin_attested","hardware_tls_installed","native_or_guest_qualification","default_runtime_integrated"],"complete frozen driver report");
 assert(r.schema==="heptakernel.task-owner-selected-plan-source.actual-report.v1"&&r.status==="PASS"&&r.last_stage==="ordinary-source-completed"&&r.fatal_error===null&&r.tests_run===3n&&r.errors===0n&&r.failures===0n&&same(r.error_details,[])&&same(r.failure_details,[]),"actual ordinary SOURCE report successful");
 assert(same(r.expected_counts,{cases:338,plan_returns:333,argument_refusals:5,plans_ready:71,ordinary_refusals:262,gate_postcondition_calls:71,VM_calls:404,VM_returns:404,actual_attempts:409,stores:21584}),"fixed complete planned finite census");
 for(const[k,n]of Object.entries({actual_attempts:409,actual_plan_attempts:338,actual_plan_returns:333,actual_gate_attempts:71,actual_gate_returns:71,observed_admission_refusals:5,actual_returns:404,observer_passes:409}))assert(r[k]===BigInt(n),"actual finite report "+k);
 assert(Array.isArray(r.attempt_summaries)&&r.attempt_summaries.length===409,"all mixed report attempt summaries");
 for(let j=0;j<409;j++){const a=at(j),s=r.attempt_summaries[j];assert(s.call_ordinal===BigInt(j)&&s.phase===a.phase&&s.ordinal===BigInt(a.case.ordinal)&&s.id===a.case.id&&s.returned===(a.phase==="gate"||a.case.expected.kind!=="ARGUMENT_REFUSAL")&&s.observer_passed===true&&s.kind===a.case.expected.kind&&s.return_u64===a.case.expected.return_u64,"fixed mixed report row identity "+j);}
 shape(r.inputs,["subject","vm","fixture","abi","driver"],"all complete source input roles");
 for(const role of["subject","vm","fixture","abi","driver"])assert(same(r.inputs[role].identity,id3(I.identity(T[role])))&&r.inputs[role].complete===true,"whole source input "+role);
 exactCounters(r.counters,"all complete actual report counters");
 assert(r.counters.parses===1n&&r.counters.calls===404n&&r.counters.returns===404n&&r.counters.stores===21584n&&r.counters.loans_started===r.counters.loans_ended,"real parse/call/return/store and closed loan census");
 assert(same(r.bounds,{instructions:65536,blocks:8192,active_frames:4,component_bytes:131072,component_lines:4096,component_functions:32,blocks_per_function:96,instructions_per_block:64,physical_parameters:16,public_physical_parameters:6})&&same(r.static_gate_bound,{instructions:27106,blocks:1267,loads:3536,stores:0})&&same(r.static_plan_bound,{instructions:32917,blocks:1728,loads:4200,stores:304}),"unchanged original capacities and explicit per-entry upper bounds");
 for(const k of["physical_origin_attested","hardware_tls_installed","native_or_guest_qualification","default_runtime_integrated"])assert(r[k]===false,"limited qualification "+k);
 const common=["return","store","load-byte","guard","instruction-charge","loan-end","root-length","block-charge"],negativeIds=common.map(x=>"plan/"+x).concat(["write-suffix-order","binding-byte","binding-guard","logical-return","binding-store","loan-root"].map(x=>"plan/"+x),common.map(x=>"gate/"+x),["ordinary-refusal/output-mutation","admission/fabricated-context","admission/charged-call"]);
 assert(Array.isArray(r.synthetic_observer_rejections)&&r.synthetic_observer_rejections.length===25,"twenty-five source observer controls, no extra VM calls");
 r.synthetic_observer_rejections.forEach((x,j)=>{shape(x,["id","rejected","scope"],"original source observer control");assert(x.id===negativeIds[j]&&x.rejected===true&&x.scope==="synthetic observer mutation only","control identity and limited scope");});
 shape(r.files,["inputs.json","observations.jsonl","checks.jsonl","unittest.stdout.txt","unittest.stderr.txt","unittest.log"],"six original files preceding report creation");
 return{report:r,report_numeric_tokens:rp.numbers.length};
}

function bindActual(b){
 shape(b,["schema","base","report_text","report_identity","root_source_review_identity","raw_metadata_index_identity","raw_files"],"explicit actual original binding");
 assert(b.schema==="heptakernel.owner-plan-original-data-binding.v1"&&typeof b.base==="string"&&b.base.startsWith("/")&&b.base.endsWith("/task-owner-selected-plan-v1-source-r1")&&!b.base.includes("//")&&!b.base.split("/").some(x=>x==="."||x===".."),"fixed actual fresh output base");
 for(const k of["report_identity","root_source_review_identity","raw_metadata_index_identity"])completeIdentity(b[k],k);
 const{report:r,report_numeric_tokens}=inspectReport(b.report_text,b.report_identity);
 const names=["observations.jsonl","checks.jsonl"];
 assert(Array.isArray(b.raw_files)&&b.raw_files.length===2,"two original metadata pairs");
 const pins=b.raw_files.map((p,j)=>{
  shape(p,["name","rows","before","after"],"complete original raw binding");assert(p.name===names[j]&&p.rows===409,"fixed raw order and rows");
  const reported=r.files[p.name];shape(reported,["path","identity","mode","before","after","rows"],"exact driver raw file record");
  assert(reported.path===b.base+"/"+p.name&&reported.rows===409n&&reported.mode===384n,"direct original output path, rows and mode");
  for(const side of["before","after"]){
   const s=reported[side];shape(s,["bytes","ctime_ns","device","inode","mode","mtime_ns","nlink","st_mode"],"complete eight raw stat fields");
   for(const k of Object.keys(s))assert(typeof s[k]==="bigint"&&s[k]>=0n&&s[k]<=U64,"exact unsigned raw stat integer "+k);
   assert(s.mode===384n&&s.st_mode===33152n&&s.nlink===1n&&s.bytes===reported.identity.bytes,"original regular0600 single-link raw");
   const m=p[side];shape(m,["path","identity","mode","nlink","version","original_response_identity"],"normalized original metadata "+side);
   completeIdentity(m.identity,"raw complete identity");completeIdentity(m.original_response_identity,"full original metadata reply identity");
   assert(m.path===reported.path&&m.mode===384&&m.nlink===1&&same(m.identity,reported.identity),"original raw metadata agrees with report");
   assert(m.identity.bytes>0&&m.identity.bytes<=409*(MAX_LINE+1)&&typeof m.version==="string"&&/^(0|[1-9][0-9]*):(0|[1-9][0-9]*):(0|[1-9][0-9]*):(0|[1-9][0-9]*):(0|[1-9][0-9]*)$/.test(m.version),"complete original stable-version spelling");
   const expected=[s.device,s.inode,s.bytes,s.mtime_ns,s.ctime_ns].map(String).join(":");
   assert(m.version===expected,"exact original version including wide nanosecond lexemes");
  }
  const stable=x=>({path:x.path,identity:x.identity,mode:x.mode,nlink:x.nlink,version:x.version});
  assert(same(stable(p.before),stable(p.after))&&same(reported.before,reported.after),"unchanged actual raw file across both captures");
  return{name:p.name,rows:p.rows,...p.before.identity,mode:384,version:p.before.version};
 });
 return{report:r,pins,report_numeric_tokens};
}

function createStream(binding,hooks={}){
 const{report,pins}=bindActual(binding);
 assert(hooks&&typeof hooks==="object"&&!Array.isArray(hooks)&&Object.keys(hooks).every(k=>["onObservationLine","onCheckLine"].includes(k))&&Object.values(hooks).every(x=>typeof x==="function"),"optional independent original-line callbacks only");
 const sums=counterZero();sums.parses=1n;
 const counts={observations:0,checks:0,plans:0,successful_plans:0,ordinary_refusals:0,admission_refusals:0,gate_postconditions:0,returned_contexts:0,zero_store_attempts:0},summaries=[],files=[];
 let phase=0,current=null,done=false,failed=false,numeric=0,wide=0,maxLine=0,maxChunk=0,maxFrames=0n;
 const protect=fn=>{assert(!done&&!failed,"single unfailed consumer");try{return fn();}catch(e){failed=true;throw e;}};
 function line(text,ordinal){
  const parsed=readLine(text);numeric+=parsed.numbers.length;wide+=parsed.numbers.filter(x=>BigInt(x.raw)>9007199254740991n).length;maxLine=Math.max(maxLine,text.length);
  if(phase===0){
   const s=inspectObservation(parsed.value,ordinal),attempt={...s.check,returned:s.returned};
   assert(same(attempt,report.attempt_summaries[ordinal]),"complete original report attempt equals independent raw observation");
   summaries.push(s);for(const k of COUNTERS)sums[k]+=s.counter_delta[k];maxFrames=maxFrames>s.frames?maxFrames:s.frames;
   counts.observations++;if(s.returned)counts.returned_contexts++;if(s.counter_delta.stores===0n)counts.zero_store_attempts++;if(s.phase==="gate")counts.gate_postconditions++;else{counts.plans++;counts[s.check.kind==="OWNER_HANDOFF_PLAN"?"successful_plans":s.check.kind==="REFUSE"?"ordinary_refusals":"admission_refusals"]++;}
   if(hooks.onObservationLine)hooks.onObservationLine(text,ordinal);
  }else{
   inspectCheck(parsed.value,ordinal,summaries[ordinal]);counts.checks++;
   if(hooks.onCheckLine)hooks.onCheckLine(text,ordinal);
  }
  current.rows++;
 }
 return{
  begin:name=>protect(()=>{
   assert(current===null&&phase<2&&name===pins[phase].name,"one original stream at a time in fixed order");
   const p=pins[phase],sha=new JsSHA("SHA-256","UINT8ARRAY"),git=new JsSHA("SHA-1","UINT8ARRAY");git.update(Uint8Array.from("blob "+p.bytes+"\0",c=>c.charCodeAt(0)));
   current={pin:p,sha,git,bytes:0,rows:0,chunks:0,framer:makeFramer(MAX_LINE,409,line)};
   return{stream:name,expected_bytes:p.bytes,expected_rows:409};
  }),
  push:(chunk,offset)=>protect(()=>{
   assert(current&&chunk instanceof Uint8Array&&chunk.length>0&&chunk.length<=65536,"bounded original raw byte chunk");
   assert(Number.isSafeInteger(offset)&&offset===current.bytes&&offset+chunk.length<=current.pin.bytes,"contiguous original byte offsets");
   current.sha.update(chunk);current.git.update(chunk);current.bytes+=chunk.length;current.chunks++;maxChunk=Math.max(maxChunk,chunk.length);current.framer.push(chunk);
   return{stream:current.pin.name,bytes:current.bytes,rows:current.rows};
  }),
  end:()=>protect(()=>{
   assert(current&&current.bytes===current.pin.bytes&&current.rows===409,"complete raw byte and row counts");
   const framing=current.framer.finish(),got={name:current.pin.name,bytes:current.bytes,rows:current.rows,sha256:current.sha.getHash("HEX"),git_blob:current.git.getHash("HEX"),chunks:current.chunks};
   assert(framing.bytes===got.bytes&&framing.rows===409&&got.sha256===current.pin.sha256&&got.git_blob===current.pin.git_blob,"complete actual raw identity and final LF");
   files.push(got);current=null;phase++;return got;
  }),
  finish:()=>protect(()=>{
   assert(current===null&&phase===2&&files.length===2,"both complete original streams verified");
   assert(same(counts,{observations:409,checks:409,plans:338,successful_plans:71,ordinary_refusals:262,admission_refusals:5,gate_postconditions:71,returned_contexts:404,zero_store_attempts:338}),"independent complete finite census");
   assert(same(sums,report.counters)&&sums.loans_started===sums.loans_ended,"all original counters and one parse close exactly");
   summaries.length=0;done=true;
   return{schema:"heptakernel.owner-plan-original-data.actual-result.v1",status:"PASS_COMPLETE_ORIGINAL_BYTES_AND_BOUNDED_DATA_SEMANTICS",
    source_report_identity:binding.report_identity,root_source_review_identity:binding.root_source_review_identity,raw_metadata_index_identity:binding.raw_metadata_index_identity,
    files,counts,counters_decimal:Object.fromEntries(COUNTERS.map(k=>[k,sums[k].toString()])),numeric_tokens_preserved:numeric,numeric_tokens_above_js_safe_integer:wide,
    maximum_line_bytes:maxLine,maximum_chunk_bytes:maxChunk,maximum_actual_frames:Number(maxFrames),raw_bytes_retained_after_finish:0,retained_observation_summaries:0,
    source_pins:PINS,scope:SCOPE,process_originals:"Separately root-qualified report and metadata identities; this reader creates no H/process evidence.",
    compressed_byte_gate:"Opaque gzip capture, compressed identities, CRC and ISIZE are a separate preceding byte gate.",
    H_calls:0,subject_VM_or_native_executions:0};
  })
 };
}

return{
 schema:"heptakernel.owner-plan-original-data.consumer.v1",
 createStream,bindActual,inspectReport,inspectObservation,inspectCheck,readLine,
 componentAttempt:ordinal=>{const a=at(ordinal),c=a.case,g=guardLayout(c);return{call_ordinal:ordinal,phase:a.phase,case_ordinal:c.ordinal,id:c.id,expected:JSON.parse(M.stringify(c.expected)),roots_hex:Object.fromEntries(Object.entries(c.roots).map(([k,v])=>[k,M.hex(v)])),guards:g.guards,views:g.suppliedViews,expected_backing_hex:g.expectedBackingHex};},
 checkSuccessfulSuffix:(caseOrdinal,result)=>{assert(Number.isSafeInteger(caseOrdinal)&&cases[caseOrdinal]&&cases[caseOrdinal].expected.kind==="OWNER_HANDOFF_PLAN","successful frozen case");return checkWriteSuffix(cases[caseOrdinal],dataObject(result));},
 componentSuffix:caseOrdinal=>{assert(Number.isSafeInteger(caseOrdinal)&&cases[caseOrdinal]&&cases[caseOrdinal].expected.kind==="OWNER_HANDOFF_PLAN","successful frozen case");return suffixOf(cases[caseOrdinal]);},
 checkFramePrefix:(ordinal,result)=>{const a=at(ordinal);assert(a.phase==="gate","separate gate attempt");return frameCheck(a.case,dataObject(result));},
 describe:()=>({source_pins:PINS,whole_preserved_data_helpers:helperSpans,raw_order:["observations.jsonl","checks.jsonl"],raw_rows:[409,409],frozen_cases:338,frozen_images:465,expected_counts:expectedCounts,mixed_attempt_order:attempts.map((a,j)=>({call_ordinal:j,phase:a.phase,ordinal:a.case.ordinal,id:a.case.id,kind:a.case.expected.kind,return_u64:a.case.expected.return_u64,logical_frame_u64:a.case.expected.logical_frame_u64??null})),maximum_chunk_bytes:65536,maximum_line_bytes:MAX_LINE,actual_binding:null,scope:SCOPE})
};
}
