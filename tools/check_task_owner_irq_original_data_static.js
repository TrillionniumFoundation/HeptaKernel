(function reviewOwnerIrqOriginalDataConsumer(U,I){
"use strict";
const utf8=s=>Uint8Array.from(I.utf8(s));
const PINS={"math":{"bytes":12980,"sha256":"da0f8a5de3fab1c8910c4dac93058c94dcf7a0afac749c356532cd0108ae03b0","git_blob":"96ee9bb667c7ac7162e8863df6148e9b4e6ed711","mode":420},"parent_reader":{"bytes":21315,"sha256":"4d1dd5e018ba9816562cb2685a6ead6932e7ba2dc7d94cd074dd7d880b3d6d28","git_blob":"8a4c3b4906054ef164db7195bc8293f511dec778","mode":420},"framer":{"bytes":1855,"sha256":"e539a20a383e95e7d666f794424ec43d0cf12d6c8683bb5a464cf48d3467afbe","git_blob":"0f879ed57f82fa17e40e4167be38ae6d8a8f9582","mode":420},"jssha":{"bytes":23448,"sha256":"4a5d3f3a3adb10c028f28e811f3938b71429090058db0563e035ea9804ecfec7","git_blob":"65dc584be7ff14356dd2a9936c37605141b28283","mode":420},"driver":{"bytes":44576,"sha256":"1efe0dade4818a0fd90a4884b6cebe340501651031b999b0fa358ae2a9f3d1a4","git_blob":"c08396e29fcc02de9da023779c7cb2d816810019","mode":420},"subject":{"bytes":19773,"sha256":"020f59f95880142b5439a9d756b16c81af2a7f5b86247636162c998c504a83fb","git_blob":"1355fe8e4ce8daeb8a868452f459ee4cbcfa2799","mode":420},"vm":{"bytes":41198,"sha256":"c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6","git_blob":"7704818d957f205892305e6d6560899382b31ce8","mode":420},"fixture":{"bytes":1694725,"sha256":"0390106b172f895d0fc9b6565d9d2386855c50641c336f3187a4449eb78ea1cd","git_blob":"310f65d3c0f751e471224b1440feeddb324141e2","mode":420},"abi":{"bytes":17734,"sha256":"1a605cad1bd7bf0d896c4a6db1028f36c942ee20451020751ec8068c97c69a02","git_blob":"53973c3f81b8c61092c85332a93b22db11d782b8","mode":420},"parent_consumer":{"bytes":25311,"sha256":"d4c82b0eb28085a016ce078a3c472fb05d911b778e96e4ac0697c40101756d1c","git_blob":"75dbc515a31e1b3c33d57bf718e5da82dbb75ff5","mode":420},"consumer":{"bytes":35444,"sha256":"c2f9242e0addb20ff2fcce7258dd5b76ac398bd998e010cfd99ebfa70ca05b65","git_blob":"6840d3834ac73c2c27497277bc571f7759dd2c11","mode":420},"inverse":{"bytes":65301,"sha256":"07e5cef304e467d62f2ea4798cbce2f418b0ad1a0441ae92c65c2925e15e0cf4","git_blob":"a9b85637b40ead6214e2fac6739bda6c5691defa","mode":420},"contract":{"bytes":9597,"sha256":"296292673e22cfdff2df102d67698870a5fa13f75b49d5be03b5b5b379c277f9","git_blob":"1858acfd9fb02245bbb50725f65b688d1fe32f9a","mode":420}};
let section="full_inputs",checks=0;const groups={};
const ok=(v,m)=>{checks++;groups[section]=(groups[section]||0)+1;if(!v)throw Error("IRQ raw static: "+section+": "+m);};
const eq=(a,b,m)=>ok(I.canonical(a)===I.canonical(b),m),has=(s,n,m)=>ok(s.includes(n),m);
const reject=(f,m)=>{let failed=false;try{f();}catch(e){failed=true;}ok(failed,m);};
eq(Object.keys(U).sort(),Object.keys(PINS).sort(),"exact13 complete input roles");
for(const[role,pin]of Object.entries(PINS)){ok(typeof U[role]==="string","complete role "+role);eq(I.identity(U[role]),pin,"whole identity "+role);}
const D=U.driver,C=U.consumer,contract=JSON.parse(U.contract),inverse=JSON.parse(U.inverse);
section="complete_parent_inverse";
eq(inverse.parent,PINS.parent_consumer,"actual75dbc parent");eq(inverse.child,PINS.consumer,"candidate full identity");
ok(inverse.edits.length===7&&inverse.whole_forward===true&&inverse.whole_reverse===true,"seven complete inverses");
let body=U.parent_consumer;const states=[];
for(const[n,e]of inverse.edits.entries()){
 eq(I.identity(body),e.before,"whole before "+n);ok(e.count===1&&body.slice(e.position,e.position+e.old.length)===e.old&&body.split(e.old).length-1===1,"exact unique old span "+n);
 body=body.slice(0,e.position)+e.new+body.slice(e.position+e.old.length);
 eq(I.identity(body),e.after,"whole after "+n);states.push({label:e.label,position:e.position,old:I.identity(e.old),new:I.identity(e.new),before:e.before,after:e.after});
}
ok(body===C,"complete whole forward");
for(const e of [...inverse.edits].reverse()){ok(body.slice(e.position,e.position+e.new.length)===e.new,"whole reverse exact span");body=body.slice(0,e.position)+e.old+body.slice(e.position+e.new.length);}
ok(body===U.parent_consumer,"complete whole reverse");
section="fixed_factory_and_preserved_helpers";
const roles=["math","parent_reader","framer","jssha","driver","subject","vm","fixture","abi"],T=Object.fromEntries(roles.map(k=>[k,U[k]]));
const factory=eval("("+C+")"),consumer=factory(T,I),description=consumer.describe();
eq(description.source_pins,Object.fromEntries(roles.map(k=>[k,PINS[k].git_blob])),"all nine exact factory pins");
eq(description.raw_order,["observations.jsonl","checks.jsonl"],"fixed raw order");eq(description.raw_rows,[782,782],"fixed raw row counts");
ok(description.actual_binding===null&&description.frozen_cases===782&&description.readonly_alias_layouts===7,"no actual binding");
ok(description.maximum_chunk_bytes===65536&&description.maximum_line_bytes===6971989,"unchanged original bounded byte framing");
const markers=[["exactCounters","readLine"],["readLine","dataObject"],["dataObject","operationCensus"],["operationCensus","verifyReturned"],["verifyReturned","task"]];
const helperPins={};
for(const[name,next]of markers){
 const at=U.parent_reader.indexOf(" function "+name+"("),end=U.parent_reader.indexOf("\n function "+next+"(",at);
 ok(at>=0&&end>at,"whole real generic helper "+name);const text=U.parent_reader.slice(at,end);helperPins[name]=I.identity(text);
 eq(helperPins[name],description.whole_preserved_data_helpers[name],"unchanged complete data helper "+name);
 has(C,'whole("'+name+'","'+next+'")',"original helper extraction "+name);
 has(U.parent_consumer,'whole("'+name+'","'+next+'")',"same parent helper extraction "+name);
}
const helperSpan=(s,start,end)=>{const a=s.indexOf(start),b=s.indexOf(end,a+start.length);ok(a>=0&&b>a,"complete common region "+start);return s.slice(a,b);};
eq(helperSpan(C,"const helperSpans={};","const program="),helperSpan(U.parent_consumer,"const helperSpans={};","const program="),"same helper loader/full five-function extraction");
eq(helperSpan(C,"function completeIdentity(v,label){","function inspectReport(").split("function originalIdentity(")[0],helperSpan(U.parent_consumer,"function completeIdentity(v,label){","function inspectReport("),"same identity/counter/incremental hashing setup before new stat helpers");
has(U.parent_reader,'need(same(loadFunctionCounts,op.loadFunctions),"exact source-function load frequency")',"actual full per-function byte frequency retained");
has(U.parent_reader,'need((starts[fn]||0n)===entries&&(returned[fn]||0n)===entries',"all actual function entry/call/return multiplicities");
has(U.parent_reader,'need(tally.returns===1n+tally.calls',"all transitive ordinary returns");
has(U.parent_reader,'need(same(backings.map(M.hex),expectedBackingHex)',"complete ordered backing replay");
section="producer_schema_and_boundaries";
function dictKeysAt(text,start){
 const at=text.indexOf("{",start);ok(start>=0&&at>=0,"fixed Python dictionary text");let depth=0,keys=[];
 for(let i=at;i<text.length;i++){const c=text[i];if(c==="{"){depth++;continue;}if(c==="}"){depth--;if(depth===0)return keys;continue;}if(c==='"'||c==="'"){let j=i+1;for(;j<text.length;j++){if(text[j]==="\\"){j++;continue;}if(text[j]===c)break;}let n=j+1;while(/\s/.test(text[n]||""))n++;if(depth===1&&text[n]===":")keys.push(text.slice(i+1,j));i=j;}}
 throw Error("complete fixed dictionary terminator absent");
}
const reportKeys=dictKeysAt(D,D.indexOf("    report = {")),checkKeys=dictKeysAt(D,D.indexOf('    return {"ordinal": row["ordinal"]')).concat("call_ordinal");
const readerReport=JSON.parse(C.match(/const rkeys=(\[[^\n]+\]);/)[1]),readerCheck=JSON.parse(C.match(/const CHECK_FIELDS=(\[[^\n]+\]);/)[1]);
eq(readerReport.slice().sort(),reportKeys.slice().sort(),"all31 actual report fields exactly");ok(reportKeys.length===31,"real report count");
eq(readerCheck.slice().sort(),checkKeys.slice().sort(),"all15 actual check fields exactly");ok(checkKeys.length===15,"real check count");
for(const key of["scope","observer_scope","failure_scope"]){const actual=D.slice(D.indexOf("    report = {")).match(new RegExp('"'+key+'": "([^"]*)"'));ok(actual&&actual[1].length>0,"true final report literal "+key);}
has(C,'T.driver.slice(T.driver.indexOf("    report = {")).match',"scope binding uses final report body, not earlier synthetic-control scope");
const boundaries=["same_plan_gate_precondition_proved","physical_origin_attested","owner_transaction_proved","IRQ_live_state_proved","real_irq_return_ready","native_or_guest_qualification","default_runtime_integrated"];
for(const k of boundaries){has(D,'"'+k+'": False',"producer qualification false "+k);has(C,'"'+k+'"',"reader qualification field "+k);}
for(const s of[
'views","result","guards","counter_delta"','["root","backing_index","offset","length","readonly"]',
'["offset","before_hex","after_hex"]','same(r.guards[j],g.guards[j])&&same(r.views[j],g.reportedViews[j])',
'result.stores.length===0','result.loads.length<=1304','result.loan_events.length===0',
'result.loans_started===0n&&result.loans_ended===0n&&result.active_loans_final===0n',
'N(result.return,4294967295','N(result.active_frames_max,3',
'BigInt(c.expected.status_u32)','comparisonCheck(c,result)',
'const expected=n?{start:1,loop:n+(match?1:0),byte:n,[match?"yes":"no"]:1}:{}'
])has(C,s,"actual readonly/source/loop guard "+s);
for(const s of[
'if(v.returned===false)','error.original_failure=original','throw error;',
'["ordinal","id","entry","views","guards","counter_delta","exception","failure_context_returned"]',
'r.failure_context_returned===false&&!Object.hasOwn(r,"result")',
'["type","module","message","traceback"]','original_envelope:v,source_context_present:false,source_context_synthesized:false',
'qualification:"FAIL_NOT_AN_ORDINARY_RETURN"'
])has(C,s,"actual exception preservation without invented context "+s);
for(const s of[
'const BOUNDS={fuel:65536,block_fuel:8192,instructions:8160,blocks:1020}',
'originalStat(x.before,x.identity','originalStat(x.after,x.identity',
'["bytes","ctime_ns","device","inode","mode","mtime_ns","nlink","st_mode"]',
'typeof v[k]==="bigint"','v.mode===384n&&v.st_mode===33152n&&v.nlink===1n',
'same(x.before,x.after)','r.counters.parses===1n&&r.counters.calls===782n&&r.counters.returns===782n',
'root_source_review_identity','raw_metadata_index_identity','original_response_identity',
'const expected=[s.device,s.inode,s.bytes,s.mtime_ns,s.ctime_ns].map(String).join(":")',
'm.version===expected','same(stable(p.before),stable(p.after))'
])has(C,s,"original metadata/lexemes/resource binding "+s);
for(const s of[
'chunk.length<=65536','offset===current.bytes','current.sha.update(chunk);current.git.update(chunk)',
'current.pin.bytes','current.framer.finish()','got.sha256===current.pin.sha256&&got.git_blob===current.pin.git_blob',
'const protect=fn=>{assert(!done&&!failed','failed=true;throw e',
'same(sums,report.counters)&&sums.stores===0n&&sums.loans_started===0n&&sums.loans_ended===0n',
'summaries.length=0;done=true','raw_bytes_retained_after_finish:0'
])has(C,s,"complete original two-stream gate "+s);
ok(!/tools\.|h_process|subprocess|exec_command|vm\.run\(|vm\.parse\(|eval\([^\n]*T\.vm/.test(C),"consumer executes no subject/compiler/H/VM");
ok(!/createSelectedFrameOriginalDataConsumer|native_task_aggregate_selected_frame_v1/.test(C),"no stale gate entry consumer");
eq(contract.factory_identity,PINS.consumer,"contract complete consumer identity");eq(contract.complete_parent_inverse,PINS.inverse,"contract full parent inverse");
eq(contract.material_identities,Object.fromEntries(roles.map(k=>[k,PINS[k]])),"contract all nine source identities");
ok(contract.actual_source_binding===null&&contract.actual_rows_consumed===0,"contract actual rows remain zero");
eq(contract.stream_contract.planned_counters,{parses:1,calls:782,returns:782,stores:0,loans_started:0,loans_ended:0},"planned counts only");
eq(contract.stream_contract.per_call_upper_bound,{instructions:8160,blocks:1020,loads:1304,stores:0,active_frames:3},"unchanged component cost bound");
section="all782_frozen_inputs_and_aliases";
const F=JSON.parse(U.fixture),images=Object.fromEntries(Object.entries(F.images).map(([k,v])=>[k,v.hex])),census={},prefixTotals={request:0,raw:0},aliasOffsets=[],rows=[];
for(let i=0;i<782;i++){
 const c=consumer.componentCase(i),r=F.cases[i];ok(c.ordinal===i&&c.id===r.id,"whole ordinal/id "+i);
 for(const name of["binding","request","raw"])ok(c[name+"_hex"]===images[r.input[name+"_image"]],"complete frozen "+name+" "+i);
 const s=c.expected.status_u32;ok(s===r.expected.status_u32&&c.expected.stores===0&&c.expected.all_roots_unchanged===true,"frozen semantic result "+i);census[s]=(census[s]||0)+1;
 ok(c.guards.length===3&&c.views.length===3,"three complete guarded view records");
 for(let j=0;j<3;j++){
  const g=c.guards[j],v=c.views[j],name=["binding","request","raw"][j],root=c[name+"_hex"];
  ok(g.before_hex===g.after_hex&&g.offset===v.offset&&v.root===j&&v.readonly===true&&v.length*2===root.length,"whole view/guard metadata "+i+"/"+j);
  ok(g.before_hex.slice(v.offset*2,(v.offset+v.length)*2)===root&&v.offset>=16&&g.before_hex.length/2-v.offset-v.length>=17,"entire root and surrounding guards "+i+"/"+j);
 }
 if(r.input.layout!==null){
  const l=r.input.layout;ok(c.shared_backing&&c.shared_backing.backing_hex===images[l.backing_image],"entire shared backing original");
  eq(c.shared_backing.views,l.views,"all three alias views");
  ok(c.guards.every(g=>g.before_hex===c.guards[0].before_hex)&&c.views.every(v=>v.backing_index===0),"one common complete readonly backing");
  aliasOffsets.push(l.views.binding.offset);
 }else{ok(c.shared_backing===null&&c.views.every((v,j)=>v.backing_index===j),"three separate backing provenances");}
 const req=c.expected.request_prefix,raw=c.expected.raw_prefix;
 ok(c.expected_request_loads.length===req*2&&c.expected_raw_loads.length===raw*2,"complete comparison load pair lengths");
 const valid=(list,fn,leftRoot,leftAt,rightAt,leftHex,rightHex)=>list.every((e,k)=>{const n=Math.floor(k/2),left=k%2===0;return e[0]===fn&&e[1]===(left?leftRoot:1)&&e[2]===(left?leftAt:rightAt)+n&&e[3]===parseInt((left?leftHex:rightHex).slice(e[2]*2,e[2]*2+2),16);});
 ok(valid(c.expected_request_loads,"oir_request_equal",0,160,0,c.binding_hex,c.request_hex),"all expected B/Q prefix bytes");
 ok(valid(c.expected_raw_loads,"asr_frame_equal",2,0,144,c.raw_hex,c.request_hex),"all expected raw/Q prefix bytes");
 prefixTotals.request+=req;prefixTotals.raw+=raw;
 rows.push({ordinal:i,id:c.id,status_u32:s,request_prefix:req,raw_prefix:raw,alias:c.shared_backing!==null});
}
eq(census,F.counts.by_status,"independent entire data census");eq(aliasOffsets,[0,1,7,8,15,16,31],"all seven frozen alias offsets");
eq(prefixTotals,{request:168465,raw:51402},"independently frozen prefix totals");
reject(()=>consumer.componentCase(-1),"negative ordinal refused");reject(()=>consumer.componentCase(782),"past-end ordinal refused");reject(()=>consumer.componentCase(true),"boolean ordinal refused");

section="immutable_snapshot_boundaries";
const publicDescription=consumer.describe();publicDescription.source_pins.driver="changed";publicDescription.scope.proved="changed";
eq(consumer.describe().source_pins,description.source_pins,"public source pin copy cannot alter factory");
eq(consumer.describe().scope,description.scope,"public scope copy cannot alter qualification");
const aliasOrdinal=F.cases.findIndex(x=>x.input.layout!==null),beforeAlias=consumer.componentCase(aliasOrdinal),changedAlias=consumer.componentCase(aliasOrdinal);
changedAlias.shared_backing.views.binding.offset++;changedAlias.expected.derived.physical_frame_u64="changed";
eq(consumer.componentCase(aliasOrdinal),beforeAlias,"nested alias/expected objects do not escape frozen case data");
const externalT={...T},isolated=factory(externalT,I);externalT.driver="changed";externalT.fixture="changed";
eq(isolated.describe().source_pins,description.source_pins,"factory retains complete original source pin snapshot");
has(C,"T=Object.freeze({...T});","source text values privately snapshotted");
has(C,"Object.keys(T).every(role=>Object.hasOwn(PINS,role))","all own role names exact");
has(C,"const boundIdentities={report:{...binding.report_identity},sourceReview:{...binding.root_source_review_identity},rawMetadata:{...binding.raw_metadata_index_identity}};","validated original identity snapshots");
has(C,"hooks=Object.freeze({...hooks});","validated callback map snapshot");
has(C,"source_report_identity:boundIdentities.report","final identity does not reread caller mutable binding");
section="generic_lossless_and_bounded_framing_only";
const M=eval("("+U.math+")")(I),lexical=[];
for(const n of["0","9007199254740991","9007199254740993","18446744073709551615"]){
 const line='{"n":'+n+'}',p=consumer.readLine(line);
 ok(p.value.n===BigInt(n)&&p.numbers.length===1&&p.numbers[0].raw===n,"exact generic unsigned numeric lexeme "+n);
 ok(M.stringify(p.value)===line,"whole numeric spelling roundtrip "+n);lexical.push({raw:n,preserved:p.value.n.toString()});
}
const badLines=['',' {"n":0}','{"n":0} ','{"n":0}\n','{"n":0}\r','{"n":-1}','{"n":-0}','{"n":+1}','{"n":01}','{"n":1.0}','{"n":1e0}','{"n":18446744073709551616}','{"n":0,"n":1}','{"__proto__":0}','{"constructor":0}','{"z":0,"a":1}','{"é":0}'];
for(const line of badLines)reject(()=>consumer.readLine(line),"generic noncanonical/unsafe token refused "+JSON.stringify(line));
const makeFramer=eval("("+U.framer+")"),generic='{"n":18446744073709551615}\n{"n":0}\n',bytes=utf8(generic),got=[];
const framer=makeFramer(128,2,(line,n)=>{const p=consumer.readLine(line);got.push({ordinal:n,line,value:p.value.n.toString()});});
let offset=0;for(const size of[1,2,3,5,8,13,21,34]){if(offset===bytes.length)break;const next=Math.min(bytes.length,offset+size);framer.push(bytes.subarray(offset,next));offset=next;}if(offset<bytes.length)framer.push(bytes.subarray(offset));
const framed=framer.finish();eq(got,[{ordinal:0,line:'{"n":18446744073709551615}',value:"18446744073709551615"},{ordinal:1,line:'{"n":0}',value:"0"}],"generic split-token original lines");
ok(framed.bytes===bytes.length&&framed.rows===2&&framed.retained_bytes===0,"bounded generic frame closes with no retained bytes");
const noRows=()=>{};
const framingBad=[
 ["empty chunk",()=>makeFramer(128,1,noRows).push(new Uint8Array())],
 ["oversize chunk",()=>makeFramer(128,1,noRows).push(new Uint8Array(65537))],
 ["CR byte",()=>makeFramer(128,1,noRows).push(Uint8Array.of(13))],
 ["nonASCII byte",()=>makeFramer(128,1,noRows).push(Uint8Array.of(255))],
 ["blank row",()=>makeFramer(128,1,noRows).push(Uint8Array.of(10))],
 ["overlong row",()=>makeFramer(1,1,noRows).push(utf8("{}\n"))],
 ["missing final LF",()=>{const f=makeFramer(128,1,noRows);f.push(utf8("{}"));f.finish();}],
 ["extra row",()=>makeFramer(128,1,noRows).push(utf8("{}\n{}\n"))],
 ["no final row",()=>makeFramer(128,1,noRows).finish()]
];
for(const[id,fn]of framingBad)reject(fn,"generic framing refusal "+id);
const poisoned=makeFramer(128,1,noRows);reject(()=>poisoned.push(Uint8Array.of(13)),"framer original failure");reject(()=>poisoned.push(utf8("{}\n")),"failed framer cannot resume");
const JsSHA=(()=>{const module={exports:{}},exports=module.exports;eval(U.jssha);return module.exports;})();
const sha=new JsSHA("SHA-256","UINT8ARRAY"),git=new JsSHA("SHA-1","UINT8ARRAY");git.update(utf8("blob "+bytes.length+"\0"));
for(let n=0;n<bytes.length;n+=7){const chunk=bytes.subarray(n,n+7);sha.update(chunk);git.update(chunk);}
const genericIdentity=I.identity(generic);ok(sha.getHash("HEX")===genericIdentity.sha256&&git.getHash("HEX")===genericIdentity.git_blob,"unchanged incremental hash complete generic bytes");
reject(()=>consumer.bindActual(null),"missing actual binding refused");reject(()=>consumer.createStream(null),"no actual stream opened without binding");
reject(()=>consumer.inspectReport("",{bytes:0,sha256:"0".repeat(64),git_blob:"0".repeat(40)}),"absent actual report refused");
reject(()=>consumer.inspectObservation("{}",0),"no fabricated successful context");reject(()=>consumer.inspectException("{}",0),"absent actual exception evidence refused");
reject(()=>consumer.inspectCheck("{}",0,null),"absent actual check refused");
const descriptionAfter=consumer.describe();ok(descriptionAfter.actual_binding===null,"no binding produced by generic tests");
return{
 schema:"heptakernel.owner-irq-original-data.static-review.v1",
 status:"PASS_FINITE_STATIC_AND_GENERIC_DATA_CHECKS_ACTUAL_INPUTS_PENDING",
 checks,checks_by_section:groups,
 input_count:Object.keys(PINS).length,input_bytes:Object.values(PINS).reduce((n,x)=>n+x.bytes,0),
 consumer:PINS.consumer,parent_consumer:PINS.parent_consumer,
 whole_parent_edits:states,whole_preserved_data_helpers:helperPins,
 schema_counts:{actual_report_fields:31,actual_check_fields:15,readonly_roots:3,raw_files:2,rows_per_raw:782},
 producer_report_fields:reportKeys,producer_check_fields:checkKeys,
 frozen_data:{cases:782,images:1082,status_census:census,alias_offsets:aliasOffsets,full_root_and_guard_checks:true,prefix_byte_totals:prefixTotals,row_table_computed_identity:I.identity(I.canonical(rows))},
 described:description,
 generic_tests:{scope:"Only unsigned-number spelling, generic JSONL framing/hash and refusal of absent evidence; no mock report, no fabricated successful VM rows.",exact_numeric_lexemes:lexical,noncanonical_line_refusals:badLines.length,framing_refusals:framingBad.length+2,generic_bytes:genericIdentity,generic_rows:2},
 actual_report_identity:null,actual_raw_identities:null,actual_rows_consumed:0,actual_binding:null,
 unproven:["actual report and all original1564 raw rows","actual source execution and process authority","complete preflight load chronology and cross-function comparison interleaving","same prior plan/gate, physical capture/stability, physical owner state and live IRQ readiness"],
 actions:{H:0,Python:0,project_parser:0,VM:0,HIA:0,compiler:0,native:0,guest:0,producer:0,staging:0,main:0}
};
})