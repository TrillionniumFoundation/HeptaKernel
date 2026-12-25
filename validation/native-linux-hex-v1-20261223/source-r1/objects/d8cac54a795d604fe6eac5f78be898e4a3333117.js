(function reviewLinuxHexOuter(T,I,B) {
"use strict";
const checks=[],ok=(x,label,details)=>{const r={check:label,pass:!!x};if(details!==undefined)r.details=details;checks.push(r);if(!x)throw Error(label);};
const eq=(a,b)=>I.canonical(a)===I.canonical(b),idEq=(a,b)=>["bytes","sha256","git_blob","mode"].every(k=>a[k]===b[k]);
const roleOrder=["prep","audit","bootstrap","selection","spec","assembler","core_bundle","core_manifest",
"parent_prep","parent_audit","parent_bootstrap","parent_selection","parent_spec","parent_assembler","parent_bundle","parent_manifest",
"prep_inverse","audit_inverse","bootstrap_inverse","selection_inverse","spec_inverse","assembler_inverse",
"prep_exact_projection","source_exact_projection","request_inverse_projection","projector","parent_qualification","parent_qualification_doc"];
ok(eq(Object.keys(T).sort(),roleOrder.slice().sort()),"all28 complete input roles");
for(const role of roleOrder)ok(typeof T[role]==="string"&&T[role].length>0,"complete immutable text "+role);
const markers=["<PRIVATE_HEX_WORKSPACE>","<PRIVATE_HEX_BASE>","<PRIVATE_HEX_PREP_KEY>","<PRIVATE_HEX_SOURCE_KEY>",
"<PRIVATE_HEX_PARENT_BASE>","<PRIVATE_HEX_PARENT_PREP_KEY>","<PRIVATE_HEX_PARENT_SOURCE_KEY>",
"<PRIVATE_HEX_ACCOUNT_HOME>","<PRIVATE_HEX_SSH_ENDPOINT>"];
ok(eq(Object.keys(B),markers),"exact nine private marker insertion order");
for(const marker of markers)ok(typeof B[marker]==="string"&&B[marker].length>0,"explicit private binding "+marker,{sha256:I.sha256(B[marker])});
const childBindings={workspace:B[markers[0]],base:B[markers[1]],prep_key:B[markers[2]],source_key:B[markers[3]]};
const parentBindings={workspace:B[markers[0]],base:B[markers[4]],prep_key:B[markers[5]],source_key:B[markers[6]]};
ok(childBindings.base===childBindings.workspace+"/linux-hex-v1-source-r1","fresh fixed Hex base");
const S=JSON.parse(T.spec),PS=JSON.parse(T.parent_spec),selection=JSON.parse(T.selection);
const texts={ "bootstrap.py":T.bootstrap,"prepare.py":T.prep,"selection-template.json":T.selection,
"source-audit.py":T.audit,"source-bundle.json":T.core_bundle,"source-manifest.json":T.core_manifest};
const parentTexts={ "bootstrap.py":T.parent_bootstrap,"prepare.py":T.parent_prep,"selection-template.json":T.parent_selection,
"source-audit.py":T.parent_audit,"source-bundle.json":T.parent_bundle,"source-manifest.json":T.parent_manifest};
const assemble=eval(T.assembler),parentAssemble=eval(T.parent_assembler);
const assembly=assemble(S,texts,childBindings,I),parentAssembly=parentAssemble(PS,parentTexts,parentBindings,I);
ok(assembly.executed===false&&parentAssembly.executed===false,"pure text assembly only, neither producer executed");
const bundle=JSON.parse(T.core_bundle),manifest=JSON.parse(T.core_manifest);
const F=Object.fromEntries(bundle.files.map(f=>[f.path,f])),R=Object.fromEntries(bundle.files.map(f=>[f.role,f]));
ok(bundle.files.length===manifest.files.length&&manifest.source_count===59&&manifest.source_bytes===742311,"all59 original source identities");
for(let n=0;n<bundle.files.length;n++){const f=bundle.files[n],m=manifest.files[n];ok(idEq(I.identity(f.text),f)&&idEq(f,m)&&f.path===m.path&&f.role===m.role,"complete canonical source "+n,{path:f.path,git_blob:f.git_blob});}
const abi=JSON.parse(R.abi.text),lock=JSON.parse(R.linux_lock.text),plan=JSON.parse(R.control_plan.text),cost=JSON.parse(R.structure_result.text);
const qualify=JSON.parse(T.parent_qualification);
ok(qualify.actual_SOURCE_tests===20&&qualify.errors===0&&qualify.failures===0&&qualify.canonical_sources===78,"actual qualified Onto SOURCE20 parent");
ok(idEq(qualify.source_bundle,I.identity(T.parent_bundle))&&idEq(qualify.source_manifest,I.identity(T.parent_manifest)),"actual qualification binds the entire parent tuple");
ok(idEq(qualify.qualification_document.identity,I.identity(T.parent_qualification_doc))&&
 S.parent_actual_source_root_review===I.identity(T.parent_qualification).git_blob,"actual parent qualification document and frozen root final");
ok(qualify.native_qualification===false&&qualify.original_performance==="BLOCKED"&&S.qualification_inherited===false,"do not inherit native or whole-domain qualification");
const units=source=>{const starts=[...source.matchAll(/^(?:def ([A-Za-z_]\w*)\(|class ([A-Za-z_]\w*)[:(]|if __name__ == )/gm)],out={};for(const s of starts){const tail=source.slice(s.index),lines=tail.split("\n");let count=1;while(count<lines.length&&(!/^\S/.test(lines[count])||/^#/.test(lines[count])))count++;const body=lines.slice(0,count).join("\n").replace(/\n+$/,"")+"\n";out[s[1]||s[2]||"__main__"]=body;}return out;};
const PU=units(T.prep),AU=units(T.audit),BU=units(T.bootstrap),PPU=units(T.parent_prep),PAU=units(T.parent_audit),PBU=units(T.parent_bootstrap);
const inverseCounts={prep:5,audit:8,bootstrap:7,selection:1,spec:1,assembler:14};
for(const role of ["prep","audit","bootstrap","selection","spec","assembler"]){
 const p=JSON.parse(T[role+"_inverse"]);let state=T["parent_"+role];
 ok(idEq(I.identity(state),p.parent)&&idEq(I.identity(T[role]),p.child)&&p.edits.length===inverseCounts[role],"full parent/child inverse endpoints "+role);
 for(const [n,e]of p.edits.entries()){
  ok(eq(Object.keys(e).sort(),["count","label","new","old","state_before"])&&e.count===1&&idEq(I.identity(state),e.state_before)&&state.split(e.old).length===2,"actual intermediate forward span "+role+"/"+n);
  state=state.replace(e.old,e.new);
 }
 ok(state===T[role],"whole forward text "+role);
 for(const [n,e]of p.edits.slice().reverse().entries()){
  ok(state.split(e.new).length===2,"unique reverse span "+role+"/"+n);state=state.replace(e.new,e.old);
  ok(idEq(I.identity(state),e.state_before),"whole reverse intermediate "+role+"/"+n);
 }
 ok(state===T["parent_"+role],"whole original parent restored "+role);
}
const retained={prep:["require","identity","stable","identity_fields","inventory","static_assignment","write_exact","dump","no_machine"],
audit:["require","identity","stable","inside","inventory","write_json","exact_equal","Audit"],
bootstrap:["require","identity","no_machine","stable"]};
const wholeUnits=[];
for(const [role,names]of Object.entries(retained)){const u=units(T[role]),p=units(T["parent_"+role]);for(const name of names){ok(u[name]===p[name],"entire qualified parent unit "+role+"/"+name);wholeUnits.push({role,name,identity:I.identity(u[name])});}}
ok(PU.hex_mathematics===AU.hex_mathematics,"same explicitly independent data-only mathematics in PREP and auditor");
const lex=eval("("+R.python_lexical.text+")"),lexical={};
for(const role of ["prep","audit","bootstrap"]){lexical[role]=lex(T[role]);ok(lexical[role].balanced_delimiters===true&&lexical[role].python_executed===false&&lexical[role].python_ast_validated===false,"lexical text boundary only "+role);}
const structure=eval("("+R.structure_checker.text+")")(R.hia.text,R.opcode_contract.text,I);
ok(JSON.stringify(structure,null,2)+"\n"===R.structure_result.text,"entire frozen738 structural/cost result reproduced from exact source");
ok(structure.check_count===738&&structure.functions.length===3,"three exact full typed functions");
for(const f of structure.functions){
 const c=selection.function_contracts[f.entry];
 ok(c.blocks===f.blocks&&c.instructions===f.instructions&&eq(c.signature,f.parameters),"actual selected function shape "+f.entry);
}
ok(eq(abi.source_counts,{functions:3,blocks:25,instructions:150})&&
 eq(selection.source_execution_bounds,{instructions:65536,blocks:8192,instructions_per_block:16,typed_parameters:16,physical_parameters:16,active_frames:1}),"unchanged bounded Hex execution/compiler contract");
ok(abi.declared_caller_profile===selection.caller_profile.name&&eq(abi.domain,selection.caller_profile.domain)&&abi.domain.count_max===2048&&abi.domain.arena_max_bytes===8192&&abi.domain.each_logical_prefix_max_bytes===4096,"explicit new caller limits, not Linux global limits");
for(let n=0;n<3;n++){const e=abi.exports[n];ok(e.name===selection.export_order[n]&&eq(e.parameter_codes,n?[7,1,1,1]:[1])&&e.scalar_register_words===(n?5:1)&&e.effect_mask===(n?14:0)&&e.output_argument_index===(n?0:null),"heterogeneous ABI entry "+n);}
const consumerObjects={abi,lock,cost,plan,selection:JSON.parse(assembly.selection_raw),bundle};
for(const role of ["prep","audit"]){
 for(const m of T[role].matchAll(/\b(abi|lock|cost|plan|selection|bundle)((?:\["[A-Za-z_][A-Za-z_0-9]*"\])+)/g)){
  let object=consumerObjects[m[1]],path=m[1];for(const token of m[2].matchAll(/\["([^"]+)"\]/g)){path+="."+token[1];ok(object!==null&&typeof object==="object"&&Object.hasOwn(object,token[1]),"actual frozen JSON consumer "+role+"/"+path);object=object[token[1]];}
 }
}
ok(lock.source_files.length===23&&lock.selected_functions.length===4,"actual Linux source-lock topology");
for(const [n,row]of lock.source_files.entries())ok(eq(Object.keys(row).sort(),["bytes","git_blob","mode","path","sha256","upstream_path"])&&row.path==="tests/linux_reference/hex_locked/"+row.upstream_path&&idEq(row,F[row.path]),"complete original Linux file "+n);
for(const d of lock.selected_functions)ok(F["tests/linux_reference/hex_locked/"+d.path].text.includes(d.signature),"full pinned C signature "+d.name);
const coreProof=JSON.parse(R.source_inverses.text);
for(const [n,p]of coreProof.transforms.entries()){
 const contract=selection.whole_inverse_contracts[n];let state=F[p.parent_path].text;
 ok(contract.role===p.role&&contract.parent===p.parent_path&&contract.candidate===p.child_path&&contract.edits===p.edits.length,"actual source inverse consumer "+n);
 for(const [j,e]of p.edits.entries()){ok(eq(Object.keys(e).sort(),["count","label","new","old","state_before"])&&e.count===1&&idEq(I.identity(state),e.state_before)&&state.split(e.old).length===2,"full real five-field source edit "+n+"/"+j);state=state.replace(e.old,e.new);}
 ok(state===F[p.child_path].text,"whole original source forward "+n);
 for(const e of p.edits.slice().reverse()){ok(state.split(e.new).length===2,"unique original source reverse "+n);state=state.replace(e.new,e.old);}
 ok(state===F[p.parent_path].text,"whole qualified source ancestor restored "+n);
}

const VM=R.vm.text,controls=R.controls.text,VMU=units(VM),CU=units(controls);
for(const s of ['0 <= depth <= 3','len(block["parameters"]) <= 16','sum(2 if typ in ("readbuf", "mutbuf") else 1',
'len(block["lines"]) <= 16','tuple(functions) == tuple(SIGNATURES)','calls == {name: set() for name in EXPORTS}'])
 ok(VM.includes(s)&&T.prep.includes(s),"actual VM consumer literal "+s);
ok(/def run\(program, entry, \*args, fuel=None, trace=False\):/.test(VM)&&!VM.includes("VALIDATION_PROFILES"),"actual original VM signature and default fuel interface");
const stdNames=["require","annotation","parameters","arguments","checked_value"];
for(const n of stdNames)ok(VMU[n]===units(R.parent_vm.text)[n],"five unchanged VM helpers "+n);
for(const n of ["require","exact_equal","hex_bytes","identity","apply_function_edit"])
 ok(CU[n]===units(R.parent_controls.text)[n],"five unchanged source-control helpers "+n);
const methods=[...controls.matchAll(/^    def (test_\w+)\(self\):/gm)].map(m=>m[1]);
ok(eq(methods,selection.test_methods)&&eq(methods,plan.test_methods)&&methods.length===20,"all exact20 original source methods");
ok(eq(plan.modules,selection.expected_project_modules)&&plan.modules.length===4,"complete four-module closure declaration");
ok(eq(plan.planned_streams,{corpus:3416,goldens:1024,properties:1160,mutants:16,parser_refusals:16,refusals:112})&&
 eq(selection.planned_observation_counts,{corpus:3416,goldens:1024,properties:1160,mutants:16,"parser-refusals":16,refusals:112}),"six exact actual list schemas");
ok(eq(plan.controlled_nonreturns,selection.planned_nonreturns)&&plan.controlled_nonreturns.length===6&&
 eq(plan.uncounted_refusals,{external_boundary:74,strict_observer:32}),"actual exception and external refusal distinction");
const pythonFiles=bundle.files.filter(f=>f.path.endsWith(".py"));const modules=new Map(pythonFiles.map(f=>[f.path.split("/").pop().slice(0,-3),f.path]));
ok(pythonFiles.length===4,"exact four actual Python files");
const edges={};for(const f of pythonFiles){const names=[...f.text.matchAll(/^import ([A-Za-z_]\w*)/gm)].map(m=>m[1]);edges[f.path]=names.filter(n=>modules.has(n)).map(n=>modules.get(n)).sort();}
const closure=new Set(),pending=[selection.paths.controls];while(pending.length){const p=pending.pop();if(!closure.has(p)){closure.add(p);pending.push(...edges[p]);}}
ok(eq([...closure].sort(),pythonFiles.map(f=>f.path).sort()),"actual inert import texts close over the four exact local modules");
const rawAssignment=(text,name)=>{const m=new RegExp("^"+name+" = json.loads\\(r'''([\\s\\S]*?)'''\\)","m").exec(text);if(!m)throw Error("literal assignment "+name);return JSON.parse(m[1]);};
const expected=rawAssignment(T.bootstrap,"EXPECTED"),parts=rawAssignment(T.bootstrap,"EXTERNAL_BUNDLE_PARTS");
for(const [name,t]of Object.entries({"prepare.py":T.prep,"selection.json":assembly.selection_raw,"source-audit.py":T.audit,"source-bundle.json":T.core_bundle}))
 ok(idEq(expected[name],I.identity(t)),"whole bootstrap original input "+name);
ok(parts.length===1&&parts[0].identity.mode===384&&parts[0].identity.bytes===822546&&
 idEq(parts[0].identity,I.identity(T.core_bundle,384))&&T.bootstrap.includes("len(external_rows) == 1")&&
 T.bootstrap.includes('"external_original_file_count": 1'),"one unchanged822546-byte bundle piece at physical0600");
ok(T.bootstrap.includes('not BASE.exists()')&&T.bootstrap.includes('with path.open("xb")')&&
 T.bootstrap.includes('first.st_nlink == 1')&&T.bootstrap.includes('item["before_version"] == after_version'),
 "complete create-only and full before/after guards retained");
for(const [name,value]of [["SELECTION_SHA256",I.identity(assembly.selection_raw).sha256],["BUNDLE_SHA256",I.identity(T.core_bundle).sha256],["AUDITOR_SHA256",I.identity(T.audit).sha256]])
 ok(T.prep.includes(name+' = "'+value+'"'),"exact PREP hash literal "+name);
ok(T.audit.includes('SELECTION_SHA256 = "'+I.identity(assembly.selection_raw).sha256+'"'),"exact auditor selection hash");
ok(AU.main.includes('unittest.defaultTestLoader.loadTestsFromTestCase(control_class)')&&
 (AU.main.match(/\.run\(suite\)/g)||[]).length===1&&AU.main.includes('getattr(module, "HexControls")'),"one full original HexControls suite only");
ok(!T.audit.includes("module.reference.")&&!T.audit.includes("module.cases.selected_cases(")&&!T.audit.includes("module.vm.run(")&&
 !T.audit.includes("module.vm.parse("),"auditor does not rerun project generator/model/parser/VM");
ok(AU.inspect_lists.includes('"parses": 34, "calls": 5622, "returns": 5616')&&
 AU.inspect_lists.includes('totals["rows"] == 5616')&&AU.inspect_lists.includes('counters[key] == totals[key] + exceptional_totals[key]'),
 "all actual returns and six original failure deltas reconcile");
ok(AU.inspect_refusals.includes('exceptional, ordinary, observer = rows[:6], rows[6:80], rows[80:]')&&
 AU.inspect_refusals.includes('row["returned_context"] is False')&&
 AU.inspect_refusals.includes('type(row["counter_delta"]) is dict'),"112 actual refusal records and no reconstructed failure context");
ok(AU.inspect_observation.includes('type(event) is tuple')&&AU.inspect_observation.includes('replay[offset] == value')&&
 AU.inspect_observation.includes('bytes(replay) == after')&&AU.inspect_observation.includes('same if check_semantics else not same'),
 "full ordered live events and meaningful semantic counterexamples");
ok(PU.hex_mathematics.indexOf('if high < 0:')<PU.hex_mathematics.indexOf('low = digit(read(')&&
 PU.hex_mathematics.indexOf('if low < 0:')<PU.hex_mathematics.indexOf('write(dst + position'),
 "exact invalid-high/no-low and invalid-low/no-write short circuits");
ok(PU.hex_mathematics.indexOf('if len(arena) > 8192:')<PU.hex_mathematics.indexOf('if count == 0:')&&
 PU.hex_mathematics.indexOf('if count == 0:')<PU.hex_mathematics.indexOf('if count > 2048:'),
 "capacity-first then no-access zero before count/offset extents");
function independent(row){
 const entries=selection.export_order;const bytes=s=>{if(!/^(?:[0-9a-f]{2})*$/.test(s))throw Error("hex");return Array.from({length:s.length/2},(_,i)=>parseInt(s.slice(2*i,2*i+2),16));};
 const arena=bytes(row.arena_hex),data=arena.slice(),events=[],w=row.raw_words.map(v=>{if(typeof v!=="string"||!/^(?:0|[1-9]\d*)$/.test(v))throw Error("word");const b=BigInt(v);if(b>=1n<<64n)throw Error("u64");return b;});
 const entry=entries.indexOf(row.entry);if(entry<0||w.length!==(entry===0?1:3))throw Error("entry");
 let completed=0,spans=null;const digit=b=>b>=48&&b<=57?b-48:((b|32)>=97&&(b|32)<=102?(b|32)-87:-1);
 const result=(r,path,admitted)=>({return:BigInt.asUintN(64,BigInt(r)).toString(),after_hex:data.map(b=>b.toString(16).padStart(2,"0")).join(""),path,admitted,completed,declared_spans:spans,memory_events:events.slice()});
 if(entry===0){if(arena.length)throw Error("scalar arena");return result(digit(Number(w[0]&255n)),"scalar",true);}
 const[d,s,n]=w;
 if(arena.length>8192)return result(-256,"capture",false);
 if(n===0n){spans={source:0,destination:0};return result(entry===1?0:d,"zero-count",true);}
 if(n>2048n)return result(-256,"count",false);
 const N=Number(n);spans={source:N*(entry===1?2:1),destination:N*(entry===1?1:2)};
 if(d>BigInt(arena.length)||s>BigInt(arena.length))return result(-256,"offset",false);
 const D=Number(d),S=Number(s);if(spans.source>arena.length-S||spans.destination>arena.length-D)return result(-256,"extent",false);
 const read=i=>{events.push(["load",i,data[i]]);return data[i];},write=(i,v)=>{data[i]=v;events.push(["store",i,v]);};
 for(let j=0;j<N;j++){if(entry===1){const h=digit(read(S+2*j));if(h<0)return result(-22,"invalid-high",true);const l=digit(read(S+2*j+1));if(l<0)return result(-22,"invalid-low",true);write(D+j,16*h+l);}else{const v=read(S+j),h=v>>4,l=v&15;write(D+2*j,h+(h<10?48:87));write(D+2*j+1,l+(l<10?48:87));}completed++;}
 return result(entry===1?0:d+2n*n,entry===1?"decoded":"encoded",true);
}
const oracle=eval("("+R.math_oracle.text+")"),literals=JSON.parse(R.goldens.text).rows;
for(const [n,row]of literals.entries())ok(eq(independent(row),row.expected)&&eq(oracle(row),row.expected),"independent complete literal consumer "+n);
const cases=eval("("+R.case_generator.text+")")(),census=JSON.parse(R.case_census.text);let mathAgreements=0;
for(const row of cases){if(!eq(independent(row),oracle(row)))throw Error("full live arithmetic disagreement "+row.label);mathAgreements++;}
ok(mathAgreements===3416&&cases.length===census.count,"all3416 complete corpus roots and ordered events crosschecked without subject execution");
for(let i=0;i<256;i++){const v=independent({label:"byte",entry:selection.export_order[0],arena_hex:"",raw_words:[String(i)]});
 const want=(i>=48&&i<=57)?i-48:(i>=65&&i<=70)?i-55:(i>=97&&i<=102)?i-87:-1;
 if(v.return!==BigInt.asUintN(64,BigInt(want)).toString())throw Error("all-byte");}
ok(true,"all256 scalar values independently classified before case folding");
const counts=Object.fromEntries(selection.export_order.map(e=>[e,0]));for(const row of cases)counts[row.entry]++;
ok(eq(counts,census.entries)&&eq(counts,{native_linux_hex_to_bin_v1:768,native_linux_hex2bin_v1:1754,native_linux_bin2hex_v1:894}),"complete unbalanced original corpus entries");

const [sb,db,eb]=structure.functions.map(f=>f.block_costs),setup=["start","zero_check","count_check","offset_check","extent_check","initialize"];
const sum=(o,ks)=>ks.reduce((n,k)=>n+o[k],0),ds=sum(db,setup),es=sum(eb,setup),dp=sum(db,["high","low","publish"]),ep=sum(eb,["encode","publish_encoded"]);
ok(eq([ds,es,dp,ep],[37,35,29,18]),"independent whole-block setup and loop sums");
const maxima={};let costPaths=0;
for(let n=1;n<=2048;n++){
 const p={decode_success:[ds+n*dp+db.success,7+3*n],
 decode_invalid_high:[ds+(n-1)*dp+db.high+db.invalid_character,8+3*(n-1)],
 decode_invalid_low:[ds+(n-1)*dp+db.high+db.low+db.invalid_character,9+3*(n-1)],
 encode_success:[es+n*ep+eb.finished,7+2*n]};
 for(const [name,[instructions,blocks]]of Object.entries(p)){
  if(instructions>65536||blocks>8192)throw Error("original bounded cost "+name);
  maxima[name]={instructions,blocks};costPaths++;
 }
}
ok(costPaths===8192&&eq(maxima,{decode_success:{instructions:59431,blocks:6151},decode_invalid_high:{instructions:59413,blocks:6149},decode_invalid_low:{instructions:59425,blocks:6150},encode_success:{instructions:36901,blocks:4103}}),"all2048 lengths and four complete success/late-failure paths");
for(const name of ["decode_success","encode_success"])ok(Object.entries(maxima[name]).every(([k,v])=>abi.dynamic_cost[name][k]===v),"actual successful cost bound "+name);
for(const name of ["decode_invalid_high","decode_invalid_low"])ok(Object.entries(maxima[name]).every(([k,v])=>abi.dynamic_cost[name]["max_"+k]===v),"actual partial-failure cost bound "+name);
const zero={zero_decode:{instructions:db.start+db.zero_check+db.success,blocks:3},zero_encode:{instructions:eb.start+eb.zero_check+eb.zero_result,blocks:3}};
for(const [name,v]of Object.entries(zero))ok(eq(v,abi.dynamic_cost[name]),"exact no-access zero path "+name);
const prefix=[];for(const label of ["start","zero_check","count_check","offset_check","extent_check"]){prefix.push(label);if(label!=="zero_check")ok(eq(abi.dynamic_cost.refusal_prefixes[label],{decode:sum(db,prefix)+db.refused,encode:sum(eb,prefix)+eb.refused}),"complete preflight refusal cost "+label);}
ok(eq(abi.dynamic_cost.scalar,{instructions:sum(sb,Object.keys(sb)),blocks:2,loads:0,stores:0})&&eq(cost.dynamic_cost,abi.dynamic_cost),"scalar leaf and entire ABI cost identity");
ok(PU.hex_cost_check.includes("for count in range(1, 2049):")&&PU.hex_cost_check.includes('instructions <= 65536 and blocks <= 8192'),"producer uses complete declared positive domain and unchanged fuel");
const exceptionalExpectations=plan.controlled_nonreturns.map((row,n)=>({...row,counter_delta:{
parses:0,calls:1,returns:0,instructions:[20,97,73,95,71,37][n],blocks:[2,13,11,13,11,7][n],internal_calls:0,loads:[0,4,2,4,2,1][n],stores:[0,2,4,2,4,0][n]}}));
ok(VMU.run.indexOf('COUNTERS["instructions"] += 1')<VMU.run.indexOf('context["instructions"] <= limit')&&
 VMU.run.indexOf('COUNTERS["blocks"] += 1')<VMU.run.indexOf('context["blocks"] <= BLOCK_FUEL[entry]'),"failed-attempt counters are incremented before actual fuel guards");
ok(AU.inspect_refusals.includes('delta["instructions"] == 37')&&AU.inspect_refusals.includes('delta["blocks"] == 7')&&AU.inspect_refusals.includes('delta["loads"] == 1 and delta["stores"] == 0'),"checked-u8 shift actual counter contract preserved");
ok(eq(parts,S.external_bundle.parts.map(p=>({name:p.name,identity:p.identity}))),"bootstrap and assembler bind the same one exact private part name and identity");
const project=eval(T.projector),projectionIdentities={};
function recoverEnvelope(role){
 const e=JSON.parse(T[role]);ok(eq(e.private_slot_insertion_order,markers)&&e.private_slots.length===9,"exact private slot order "+role);
 for(let i=0;i<9;i++){const p=e.private_slots[i];ok(p.marker===markers[i]&&p.bytes===I.utf8(B[p.marker]).length&&p.sha256===I.sha256(B[p.marker]),"actual private slot identity "+role+"/"+i);}
 const raw=project(e.projection,B,"restore",I).text;
 ok(idEq(I.identity(raw),e.original_identity)&&project(raw,B,"project",I).text===e.projection,"whole reversible original lexical bytes "+role);
 projectionIdentities[role]=e.original_identity;return raw;
}
const prepRaw=recoverEnvelope("prep_exact_projection"),sourceRaw=recoverEnvelope("source_exact_projection");
ok(prepRaw===assembly.prep_request_raw&&sourceRaw===assembly.source_request_raw,"both exact original requests equal independent complete assembly");
const requestInverse=JSON.parse(recoverEnvelope("request_inverse_projection")),fieldFacts=[];
ok(requestInverse.no_execution===true&&requestInverse.transforms.length===2,"two complete request inverses remain unexecuted");
for(const phase of ["PREP","SOURCE"]){
 const raw=phase==="PREP"?assembly.prep_request_raw:assembly.source_request_raw;
 const oldRaw=phase==="PREP"?parentAssembly.prep_request_raw:parentAssembly.source_request_raw;
 const tr=requestInverse.transforms.find(x=>x.phase===phase),child=JSON.parse(raw),parent=JSON.parse(oldRaw);
 ok(tr.parent_request_raw===oldRaw&&tr.candidate_request_raw===raw&&idEq(requestInverse.parent_phases[phase],I.identity(oldRaw))&&idEq(requestInverse.candidate_phases[phase],I.identity(raw)),"whole exact parent/child request "+phase);
 const expectedFields=["args","cwd","env","executable","host","idempotency_key","memory_max_bytes","nice",...(phase==="PREP"?["stdin"]:[]),"timeout_seconds"];
 const changed=phase==="PREP"?["args","idempotency_key","stdin"]:["args","cwd","idempotency_key"];
 ok(eq(Object.keys(child).sort(),expectedFields.slice().sort())&&eq(Object.keys(parent).sort(),expectedFields.slice().sort())&&eq(tr.complete_fields,expectedFields.slice().sort()),"all actual original request fields "+phase);
 ok(eq(tr.changed_fields,changed)&&eq(tr.edits.map(e=>e.field),changed)&&eq(tr.unchanged_fields,expectedFields.filter(f=>!changed.includes(f)).sort()),"only declared exact field edits "+phase);
 let state=JSON.parse(oldRaw);for(const e of tr.edits){ok(eq(state[e.field],e.old)&&eq(child[e.field],e.new),"exact old/new request field "+phase+"/"+e.field);state[e.field]=e.new;}
 ok(I.canonical(state)===raw,"whole request forward "+phase);
 for(const e of tr.edits.slice().reverse()){ok(eq(state[e.field],e.new),"exact reverse field "+phase+"/"+e.field);state[e.field]=e.old;}
 ok(I.canonical(state)===oldRaw,"whole original request reverse "+phase);
 for(const f of expectedFields.filter(f=>!changed.includes(f)))ok(eq(child[f],parent[f]),"complete preserved request field "+phase+"/"+f);
 ok(child.host==="desktop"&&child.executable==="/usr/bin/python3"&&eq(child.args.slice(0,3),["-I","-S","-B"])&&
 child.memory_max_bytes===1073741824&&child.nice===10&&child.timeout_seconds===(phase==="PREP"?300:1200)&&eq(child.env,{LC_ALL:"C.UTF-8",TZ:"UTC"})&&
 !Object.hasOwn(child,"cpu_quota_percent")&&!Object.hasOwn(child,"cpu_quota"),"entire original resource and isolation contract "+phase);
 ok(phase==="PREP"?child.stdin===assembly.stdin_raw&&!child.stdin.includes('"name": "source-bundle.json"'):!Object.hasOwn(child,"stdin"),"actual explicit/omitted stdin "+phase);
 fieldFacts.push({phase,complete_fields:expectedFields,changed_fields:changed,unchanged_fields:tr.unchanged_fields,parent_identity:I.identity(oldRaw),candidate_identity:I.identity(raw)});
}

const rejections=[],clone=x=>JSON.parse(JSON.stringify(x));
function reject(label,mutate){
 const s=clone(S),t={...texts},b={...childBindings};mutate(s,t,b);
 let message=null;try{assemble(s,t,b,I);}catch(error){message=String(error.message);}
 ok(message!==null,"assembler rejects "+label);rejections.push({label,rejected:true,error:message});
}
reject("wrong-base",(_s,_t,b)=>b.base+="-other");
reject("wrong-prep-key",(_s,_t,b)=>b.prep_key+="-other");
reject("wrong-source-key",(_s,_t,b)=>b.source_key+="-other");
reject("extra-private-binding",(_s,_t,b)=>b.unreviewed="x");
reject("missing-private-binding",(_s,_t,b)=>delete b.workspace);
reject("changed-frozen-binding-order",s=>s.binding_order.reverse());
reject("changed-frozen-input-order",s=>s.input_order.reverse());
for(const role of S.input_order){reject("missing-whole-input/"+role,(_s,t)=>delete t[role]);reject("changed-whole-input/"+role,(_s,t)=>t[role]+="\n");}
reject("extra-whole-input",(_s,t)=>t["unreviewed.py"]="pass\n");
reject("changed-cpu-contract",s=>s.phases.SOURCE.cpu_quota=100);
reject("explicit-source-stdin",s=>s.phases.SOURCE.stdin="");
reject("changed-prep-memory",s=>s.phases.PREP.memory_max_bytes*=2);
reject("changed-source-timeout",s=>s.phases.SOURCE.timeout_seconds++);
reject("changed-nice",s=>s.phases.SOURCE.nice=0);
reject("two-bundle-parts",s=>s.external_bundle.parts.push(clone(s.external_bundle.parts[0])));
reject("nonzero-first-offset",s=>s.external_bundle.parts[0].offset=1);
reject("public-part-mode",s=>s.external_bundle.parts[0].identity.mode=420);
reject("parent-traversal-part-name",s=>s.external_bundle.parts[0].name="../part");
reject("short-original-part",s=>s.external_bundle.parts[0].identity.bytes--);
reject("different-part-hash",s=>s.external_bundle.parts[0].identity.sha256="0".repeat(64));
reject("larger-caller-count",s=>s.caller_profile.domain.count_max=2049);
reject("expanded-instruction-budget",s=>s.source_execution_bounds.instructions=524288);
reject("expanded-physical-parameter-budget",s=>s.source_execution_bounds.physical_parameters=17);
reject("different-selection-identity",s=>s.selection_identity.sha256="0".repeat(64));
reject("different-inputs-identity",s=>s.input_manifest_identity.git_blob="0".repeat(40));
for(const role of roleOrder)for(const marker of [markers[0],markers[7],markers[8]])ok(!T[role].includes(B[marker]),"public original excludes private literal "+role+"/"+marker);
for(const role of ["prep","audit","bootstrap","selection","spec","assembler","core_bundle","core_manifest"])
 for(const marker of markers)ok(!T[role].includes(marker),"native literal marker cannot collide with projection restoration "+role+"/"+marker);
return {
schema:"heptakernel.hex-source-outer-complete-review.v1",state:"PASS_STATIC_UNEXECUTED",
check_count:checks.length,checks,input_order:roleOrder,private_binding_insertion_order:markers,
actual_parent:{main:S.parent_actual_published_main,source_root_review:S.parent_actual_source_root_review,source_tests:20,source_files:78},
candidate:{sources:59,source_bytes:742311,new_paths:58,linux_originals:23,project_modules:4,source_tests_planned:20,
 caller_profile:selection.caller_profile.name,execution_bounds:selection.source_execution_bounds,computed:assembly.computed},
whole_inverse_counts:inverseCounts,whole_preserved_units:wholeUnits,lexical_text_inspection:lexical,
exact_core_structure:{checks:structure.check_count,result_identity:I.identity(R.structure_result.text)},
independent_data_math:{literal_complete_roots:literals.length,corpus_complete_roots:mathAgreements,scalar_byte_domain:256,
 ordered_events_checked:true,original_case_order_preserved:true,per_entry:counts},
complete_cost_paths:{positive_lengths:2048,paths_checked:costPaths,separate_maxima:maxima,zero,original_limits:{instructions:65536,blocks:8192}},
controlled_nonreturn_expectations:{status:"PLANNED_SOURCE_ASSERTIONS_NOT_MEASURED",rows:exceptionalExpectations},
request_field_inverses:fieldFacts,projections:projectionIdentities,assembly_rejections:rejections,
capture_topology:{PREP:{new_critical:5,durables:13,stdin:"EXPLICIT"},SOURCE:{new_critical:5,qualified_PREP_selection_donor:1,durables:12,stdin:"OMITTED"},raw_streams:6},
staging:{state:"NOT_INSTALLED",parts:1,original_bundle_bytes:822546,physical_mode:384,max_part_bytes:900000,root_only:true},
execution:{H:0,staging:0,producer:0,project:0,Python:0,VM:0,HIA:0,compiler:0,native:0,main_writes:0},
limits:"Only static complete text, independent integer/live-arena arithmetic and pure-JS request assembly. No source-control, native, constant-time or whole-Linux qualification is claimed."
};
})
