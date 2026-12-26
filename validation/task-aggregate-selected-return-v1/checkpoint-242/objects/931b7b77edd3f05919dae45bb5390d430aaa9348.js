(function reviewSelectedRequestSourceDriver(T,I) {
 "use strict";
 const records=[];
 function check(name,ok,detail=null){records.push({name,pass:!!ok,detail});if(!ok)throw Error(name);}
 const identity=x=>I.identity(x),equal=(a,b)=>I.canonical(a)===I.canonical(b);
 const pins={
  parent_driver:"5e629f59cb1d0b2979fc37b5ec7a197368b49886",
  driver:"3ec29d7cdf60ed1af8f6c671ae4288380660fa3f",
  inverse:"4ddcd5bb88d9e26a482aecd14ecd57b7767980d7",
  subject:"280cc334348f6279c33cddbe338ddf4642fb3f21",
  vm:"7704818d957f205892305e6d6560899382b31ce8",
  abi:"1bac4a7c0e20aabefb6f2e66455aad3df3e09287",
  fixture:"a9fc6b8e7ccf3e49fb8667f44c4e15ac1a8e9b47",
  aggregate_reference:"72a7eb80f7aac59ca153696d33bd0ea8d43f5908",
  gate_reference:"156d241e0758708570532c0d52c8dd8be43fa130",
  reference:"2d49ce997018d1e461e60db9487f9c82967cbce5"
 };
 check("complete ten role names",equal(Object.keys(T).sort(),Object.keys(pins).sort()));
 for(const[k,v]of Object.entries(pins))check("full input "+k,typeof T[k]==="string"&&identity(T[k]).git_blob===v);
 const d=T.driver,p=T.parent_driver,abi=JSON.parse(T.abi),fixture=JSON.parse(T.fixture),inverse=JSON.parse(T.inverse);
 check("four complete parent edits",inverse.edit_count===4&&inverse.edits.length===4);
 check("parent full identity",equal(inverse.parent,identity(p)));
 check("candidate full identity",equal(inverse.candidate,identity(d)));
 let state=p;
 for(const[i,e]of inverse.edits.entries()){
  check("forward ordinal "+i,e.ordinal===i);
  check("forward state "+i,equal(identity(state),e.before_state));
  const at=state.indexOf(e.before);
  check("forward literal unique "+i,at>=0&&state.indexOf(e.before,at+1)<0);
  check("forward byte offset "+i,I.utf8(state.slice(0,at)).length===e.utf8_offset);
  state=state.slice(0,at)+e.after+state.slice(at+e.before.length);
  check("after state "+i,equal(identity(state),e.after_state));
 }
 check("entire forward equals candidate",state===d);
 for(const e of inverse.edits.slice().reverse()){
  const at=state.indexOf(e.after);
  check("reverse literal unique "+e.ordinal,at>=0&&state.indexOf(e.after,at+1)<0);
  state=state.slice(0,at)+e.before+state.slice(at+e.after.length);
  check("reverse full state "+e.ordinal,equal(identity(state),e.before_state));
 }
 check("entire reverse equals actual parent",state===p);
 function body(s,n){const at=s.indexOf("def "+n+"(");if(at<0)throw Error(n);const re=/\n(?:def |if __name__)/g;re.lastIndex=at+4;const m=re.exec(s);return s.slice(at,m?m.index+1:s.length);}
 const retained=["require","canonical","unique_json","identity","stat_fields","exact_read","counter_delta",
  "append_record","snapshot_backings","new_text","new_json","decode_hex","readonly_closure","observe","self_record"];
 for(const n of retained)check("whole original helper "+n,body(d,n)===body(p,n));
 check("no executable process/native/network dependency",!/(?:subprocess|os\.system|ctypes|socket|import\s+requests|from\s+requests)/.test(d));
 check("only two VM entry call sites",(d.match(/vm\.run\(/g)||[]).length===2);
 check("separate constructor entry",d.includes("result = vm.run(program, CONSTRUCTOR, *roots)"));
 check("separate frozen gate entry",d.includes("gate_result = vm.run(program, ENTRY, *gate_roots)"));
 check("no fuel overrides",!/(?:vm\.run[\s\S]{0,100}(?:fuel|trace)\s*=)/.test(d));
 check("one explicit parse",(d.match(/vm\.parse\(/g)||[]).length===1&&d.includes("vm.parse(source, signatures=signatures, exports=exports)"));
 check("only pinned raw VM compilation",d.includes('exec(compile(raw["vm"], str(input_dir / MATERIAL["vm"]["basename"]), "exec",')&&!/exec\(source/.test(d));
 check("exact private output basename",d.includes('BASE_NAME = "task-aggregate-selected-request-v1-source-r1"'));
 check("new output no overwrite",d.includes('not output.exists() and not output.is_symlink()')&&d.includes("output.mkdir(mode=0o700, parents=False, exist_ok=False)"));
 check("raw exclusive creation",d.includes('.open("x", encoding="utf-8", newline="\\n")')&&!/\.open\(["'](?:w|a)/.test(d));
 check("original permission mask",d.includes("os.umask(0o077)")&&d.includes('stat.S_IMODE(before.st_mode) == 0o600'));
 check("actual input complete hashes and stat",body(d,"exact_read")===body(p,"exact_read"));
 check("actual self bytes retained",body(d,"self_record")===body(p,"self_record"));
 check("all errors retain actual original",d.includes('record["exception"] = error')&&d.includes('gate_record["exception"] = gate_error')&&
  d.includes('record["failure_context_returned"] = False')&&d.includes('gate_record["failure_context_returned"] = False'));
 const main=d.slice(d.indexOf("def main("));
 const recordAt=main.indexOf('"phase": "constructor", "call_ordinal": call_ordinal');
 check("constructor raw before observer",recordAt>=0&&recordAt<main.indexOf("check = observe_constructor("));
 check("admission raw before observer",recordAt<main.indexOf("check = observe_admission("));
 check("gate raw before observer",main.indexOf('"phase": "gate", "call_ordinal": call_ordinal')<main.indexOf("check = observe(program"));
 check("failed constructor never reaches gate",main.indexOf('self.fail(canonical(check["error"]))')<main.indexOf("gate_result = vm.run")&&
  main.indexOf('if row["expected"]["kind"] != "REQUEST_READY":')<main.indexOf("gate_result = vm.run"));
 check("real output supplied to gate",main.includes('bytes(backing[1][roots[1].offset:')&&main.includes('vm.RootView(root.backing, root.offset, root.length, readonly=True)'));
 check("same returned frame address",main.includes('gate_result["return"] == result["return"]'));
 check("three ordinary SOURCE methods",(d.match(/^\s+def test_/gm)||[]).length===3);
 check("original default VM not mutated",!/(?:vm\.(?:INSTRUCTION_FUEL|BLOCK_FUEL|SOURCE_BOUNDS|SIGNATURES|EXPORTS)\s*=(?!=))/.test(d));

 const lex=function lex(s) {
 const stack=[];let i=0,line=1,strings=0;
 while(i<s.length){const c=s[i];if(c==="\n"){line++;i++;continue;}if(c==="#"){while(i<s.length&&s[i]!=="\n")i++;continue;}
 if(c==="\""||c==="'"){const triple=s.slice(i,i+3)===c.repeat(3),q=triple?c.repeat(3):c;i+=q.length;let done=false;while(i<s.length){if(s[i]==="\\"){i+=2;continue;}if(s.slice(i,i+q.length)===q){i+=q.length;done=true;break;}if(s[i]==="\n"){if(!triple)throw Error("singleline string at"+line);line++;}i++;}if(!done)throw Error("unclosedstring");strings++;continue;}
 if("([{".includes(c))stack.push({c,line});else if(")]}".includes(c)){const a=stack.pop();if(!a||"([{".indexOf(a.c)!==")]}".indexOf(c))throw Error("unbalanced "+line);}
 i++;
 }if(stack.length)throw Error("unclosed group"); return{lines:line,strings,groups_closed:true};
};

 const headers=[...T.subject.matchAll(/^fn (\w+)\((.*?)\) -> \(([^)]+)\) effects\(([^)]+)\) entry\(start\)$/gm)].map(m=>({
  name:m[1],types:m[2].split(",").filter(Boolean).map(x=>x.split(":")[1]),result:m[3],effects:m[4].split(",")}));
 function pyTuple(a){return "("+a.map(x=>JSON.stringify(x)).join(", ")+(a.length===1?",":"")+")";}
 const signatureText="COMPONENT_SIGNATURES = {\n"+headers.map(s=>"    "+JSON.stringify(s.name)+": ("+pyTuple(s.types)+", "+JSON.stringify(s.result)+", "+pyTuple(s.effects)+"),").join("\n")+"\n}\n";
 check("entire explicit22 signature literal",headers.length===22&&d.includes(signatureText));
 const removed=["native_task_aggregate_owner_check_v1","native_task_aggregate_rearm_plan_v1","gao_new_frame","gao_request_tail","tr_rearm_check"];
 for(const h of headers){
  const literal=JSON.stringify(h.name)+": ("+pyTuple(h.types)+", "+JSON.stringify(h.result)+", "+pyTuple(h.effects)+")";
  if(!["native_task_aggregate_selected_frame_v1","native_task_aggregate_selected_request_v1","asr_frame_equal"].includes(h.name)){
   check("retained default signature "+h.name,T.vm.includes(literal));
  }
  check("physical parameter cap "+h.name,h.types.reduce((s,x)=>s+(x.endsWith("buf")?2:1),0)<=16);
 }
 for(const x of removed)check("unused source function excluded "+x,!headers.some(h=>h.name===x)&&T.vm.includes('"'+x+'":'));
 check("original default24 signature inventory",(T.vm.slice(T.vm.indexOf("SIGNATURES = {"),T.vm.indexOf("INSTRUCTION_FUEL =")).match(/^    "\w+":/gm)||[]).length===24);
 check("two exact exported names",T.subject.split("\n")[1]==="exports(native_task_aggregate_selected_frame_v1,native_task_aggregate_selected_request_v1)"&&d.includes("exports = (ENTRY, CONSTRUCTOR)"));
 check("whole subject bound",identity(T.subject).bytes===111094&&identity(T.subject).bytes<=131072&&T.subject.split("\n").length<=4097);
 const bound=abi.bounds;
 check("unchanged instruction and block budget",bound.instruction_fuel===65536&&bound.block_fuel===8192&&d.includes("vm.INSTRUCTION_FUEL == 65536 and vm.BLOCK_FUEL == 8192"));
 check("unchanged frame budget",bound.active_frames===4&&d.includes('"public_physical_parameters": 6, "active_frames": 4}'));
 check("constructor cost whole binding",equal(bound.constructor_static_upper_bound,{active_frames:3,blocks:1280,instructions:26147,loads:3224,stores:304}));
 check("gate cost whole binding",equal(bound.gate_static_upper_bound,{active_frames:4,blocks:1267,instructions:27106,loads:3536,stores:0}));
 check("full subject identity in ABI",equal(abi.source.identity,identity(T.subject)));
 check("full fixture identity in ABI",equal(abi.planned_SOURCE.fixture,identity(T.fixture)));
 const mat=JSON.parse(d.match(/MATERIAL = (\{[\s\S]*?\n\})\n/)[1]);
 for(const [role,source]of Object.entries({subject:T.subject,vm:T.vm,fixture:T.fixture,abi:T.abi})){
  const got=identity(source);
  check("full driver input pin "+role,["bytes","sha256","git_blob"].every(k=>mat[role][k]===got[k]));
 }
 const ctorName="native_task_aggregate_selected_request_v1";
 const ctor=T.subject.slice(T.subject.indexOf("fn "+ctorName+"("));
 const blocks=Object.fromEntries([...ctor.matchAll(/^block (\w+)\([^\n]*\)\n([\s\S]*?)(?=^block|^end)/gm)].map(m=>[m[1],m[2]]));
 check("complete constructor35 blocks",Object.keys(blocks).length===35);
 const fields=abi.request_format.fields;
 check("complete18 fields",fields.length===18&&fields.every((x,i)=>x.offset===8*i&&x.bytes===8&&x.type==="u64_le"));
 for(const[i,f]of fields.entries()){
  const b=blocks["word"+i];
  const constants=Object.fromEntries([...b.matchAll(/^\s+(\w+):\w+ = const\(\) \{"value":(\d+)\}/gm)].map(m=>[m[1],m[2]]));
  const writes=[...b.matchAll(/call\(([^)]+)\) \{"function":"tw_write"\}/g)];
  check("one exact word writer "+i,writes.length===1);
  const args=writes[0][1].split(",");
  check("word output+offset "+i,args[0]==="word"+i+"_out"&&constants[args[1]]===String(f.offset));
  const reads=[...b.matchAll(/(\w+):u64 = call\(([^)]+)\) \{"function":"gao_read"\}/g)];
  if(f.aggregate_offsets){
   check("one exact metadata read "+i,reads.length===1&&args[2]===reads[0][1]);
   const readOffset=reads[0][2].split(",")[1];
   let expected;
   if(constants[readOffset]!==undefined)expected=[constants[readOffset],constants[readOffset]];
   else{
    const sel=b.match(new RegExp(readOffset+":u64 = select\\(([^)]+)\\)"));
    check("literal slot select "+i,!!sel);
    const names=sel[1].split(",");
    check("canonical selector "+i,names[0]==="word"+i+"_parent");
    expected=[constants[names[1]],constants[names[2]]];
   }
   check("both slot source offsets "+i,equal(expected,[String(f.aggregate_offsets.parent),String(f.aggregate_offsets.child)]));
  }else if(f.offset===80){
   check("prevalidated address forwarded "+i,reads.length===0&&args[2]==="word"+i+"_address");
  }else check("full-u64 literal field "+i,reads.length===0&&constants[args[2]]===f.exact);
  check("exact next block "+i,b.includes("jump "+(i===17?"frame":"word"+(i+1))+"("));
 }
 check("single160-byte frame copy",/\bconst\(\) \{"value":160\}/.test(blocks.frame)&&
  (blocks.frame.match(/buffer.copy_range/g)||[]).length===1&&blocks.frame.includes('"value":144')&&
  blocks.frame.includes('"value":320')&&blocks.frame.includes('"value":480'));
 for(const block of ["start",...Array.from({length:9},(_,i)=>"c"+i),"ledger","selected","address","shape","invalid","pending"]){
  check("pre-write block has no mutation "+block,!/buffer.store|buffer.copy_range|"function":"tw_write"/.test(blocks[block]));
 }
 check("constructor source does not call gate",!ctor.includes('"function":"native_task_aggregate_selected_frame_v1"'));
 check("full-view permission before call count",T.vm.indexOf('"mutable public backing permission"')<T.vm.indexOf('COUNTERS["calls"] += 1'));
 check("disjoint before call count",T.vm.indexOf("_disjoint(supplied_args, types)")<T.vm.indexOf('COUNTERS["calls"] += 1'));
 check("zero-extent nonoverlap",T.vm.includes("value.length > 0 and other.length > 0"));
 check("memory copy logical byte charging",T.vm.includes('context["memory_events"].append(("load", source.root, at, byte))')&&
  T.vm.includes('context["memory_events"].append(("store", destination.root, at, byte))'));

 const A=eval(T.aggregate_reference)(),S=eval(T.gate_reference)(A),C=eval(T.reference)(A,S);
 const decode=h=>Uint8Array.from(h.match(/../g)||[],x=>parseInt(x,16));
 const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
 const word=(b,o)=>{let n=0n;for(let i=7;i>=0;i--)n=(n<<8n)|BigInt(b[o+i]);return n;};
 function put(b,o,n){for(let i=0;i<8;i++){b[o+i]=Number(n&255n);n>>=8n;}check("u64 write fits",n===0n);}
 check("complete102 fixture",fixture.cases.length===102&&equal(fixture.counts,{cases:102,constructor_returns:97,argument_refusals:5,requests_ready:58,ordinary_refusals:39}));
 const count={requests_ready:0,ordinary_refusals:0,argument_refusals:0},traces=[],admission=[],actualScope={H:0,Python:0,VM:0,HIA:0,compiler:0,native:0,process:0,main:0};
 for(const [ordinal,r]of fixture.cases.entries()){
  check("fixture ordinal "+ordinal,r.ordinal===ordinal);
  const a=decode(r.input.authority_hex),out=decode(r.input.output_hex),layout=r.layout;
  check("complete authority identity "+ordinal,equal(identity(a),r.input_identity.authority));
  check("complete initial output identity "+ordinal,equal(identity(out),r.input_identity.output));
  const ref=C.run(a,out,layout);
  check("original complete expected data "+ordinal,equal(ref,r.expected));
  const overlap=!!(layout?.same_backing&&a.length&&out.length&&
   layout.authority_offset<layout.output_offset+out.length&&layout.output_offset<layout.authority_offset+a.length);
  const denied=!!layout?.output_readonly||overlap;
  check("independent input admission "+ordinal,(r.expected.kind==="ARGUMENT_REFUSAL")===denied);
  const prefix=16+ordinal%8;
  let backing,offsets,indices;
  if(layout?.same_backing){
   const payload=decode(r.shared_backing_hex),whole=new Uint8Array(prefix+payload.length+17);whole.fill(0xA5,0,prefix);whole.set(payload,prefix);whole.fill(0xD5,prefix+payload.length);
   backing=[whole];offsets=[prefix+layout.authority_offset,prefix+layout.output_offset];indices=[0,0];
  }else{
   backing=[a,out].map((payload,i)=>{const n=16+(ordinal+i)%8,b=new Uint8Array(n+payload.length+17);b.fill(0xA0+i,0,n);b.set(payload,n);b.fill(0xD0+i,n+payload.length);return b;});
   offsets=[16+ordinal%8,16+(ordinal+1)%8];indices=[0,1];
  }
  for(const[i,b]of [a,out].entries())check("complete backing input "+ordinal+"/"+i,hex(backing[indices[i]].subarray(offsets[i],offsets[i]+b.length))===hex(b));
  const after=backing.map(b=>b.slice());
  if(ref.kind==="REQUEST_READY"){
   count.requests_ready++;
   const slot=word(a,24),which=slot===0n?"parent":"child",frame=slot===0n?320:480,constructed=new Uint8Array(304);
   check("valid full selected slot "+ordinal,slot===0n||slot===1n);
   for(const f of fields){
    const value=f.offset===80?word(a,1744)+BigInt(frame):f.aggregate_offsets?word(a,f.aggregate_offsets[which]):BigInt(f.exact);
    put(constructed,f.offset,value);
   }
   constructed.set(a.subarray(frame,frame+160),144);
   check("complete304 bytes from ABI "+ordinal,hex(constructed)===r.expected.output_hex);
   check("full constructor/gate numeric address "+ordinal,S.check(a,constructed).return_u64===r.expected.return_u64&&
    r.expected.gate_return_u64===r.expected.return_u64);
   const events=[],loads=[];
   for(const f of fields){
    if(f.aggregate_offsets){const at=f.aggregate_offsets[which];for(let i=0;i<8;i++){
     events.push(["load",0,at+i,a[at+i]]);loads.push(["gao_read",0,at+i,a[at+i]]);
    }}
    for(let i=0;i<8;i++)events.push(["store",1,f.offset+i,constructed[f.offset+i]]);
   }
   for(let i=0;i<160;i++){events.push(["load",0,frame+i,a[frame+i]]);loads.push([ctorName,0,frame+i,a[frame+i]]);events.push(["store",1,144+i,constructed[144+i]]);}
   check("full suffix length "+ordinal,events.length===568&&loads.length===264);
   const stores=events.filter(e=>e[0]==="store");
   check("all304 ascending write positions "+ordinal,stores.length===304&&stores.every((e,i)=>e[1]===1&&e[2]===i&&e[3]===constructed[i]));
   check("all264 immutable authority reads "+ordinal,events.filter(e=>e[0]==="load").every(e=>e[1]===0&&a[e[2]]===e[3]));
   for(const e of stores)after[indices[1]][offsets[1]+e[2]]=e[3];
   traces.push({ordinal,events:identity(I.canonical(events)),function_loads:identity(I.canonical(loads)),complete_output:identity(constructed)});
  }else{
   count[denied?"argument_refusals":"ordinary_refusals"]++;
   check("refusal full output unchanged "+ordinal,r.expected.output_hex===hex(out)&&r.expected.stores===0&&r.expected.gate_return_u64===null);
   if(denied)admission.push({ordinal,kind:layout.output_readonly?"readonly":"overlap",counter_delta:"all ten zero; expected future actual",context:"none"});
   else check("ordinary distinct refusal codes "+ordinal,["18446744073709551594","18446744073709551611","18446744073709551605"].includes(r.expected.return_u64));
  }
  check("authority unchanged after mathematical stores "+ordinal,hex(after[indices[0]].subarray(offsets[0],offsets[0]+a.length))===hex(a));
  for(const[i,b]of backing.entries()){
   const expect=b.slice();
   if(ref.kind==="REQUEST_READY"&&i===indices[1])expect.set(decode(r.expected.output_hex),offsets[1]);
   check("entire physical after including guards "+ordinal+"/"+i,hex(expect)===hex(after[i]));
  }
  check("entire expected output after "+ordinal,hex(after[indices[1]].subarray(offsets[1],offsets[1]+out.length))===r.expected.output_hex);
 }

 check("exact outcome census",equal(count,{requests_ready:58,ordinary_refusals:39,argument_refusals:5}));
 check("five precise SOURCE admission rows",equal(admission.map(x=>x.ordinal),[93,94,95,96,97]));
 check("raw attempts160 vs VM155",fixture.cases.length+count.requests_ready===160&&fixture.cases.length-count.argument_refusals+count.requests_ready===155);
 check("planned17632 byte stores",count.requests_ready*304===17632);
 check("20 observer synthetic mutations only",d.includes('self.assertEqual(len(negative_checks), 20)')&&d.includes('"scope": "synthetic observer mutation only"'));
 check("all ordinary-refusal output checked",d.includes('"ordinary-refusal/output-mutation"')&&d.includes('"every backing byte unchanged except the exact successful output"'));
 check("admission ctx never fabricated",d.includes('("fabricated-context", "charged-call")')&&d.includes('"no fabricated failed context"'));
 check("entire write suffix actually compared",d.includes('[tuple(x) for x in result["memory_events"][first_store:]] == suffix')&&d.includes('[tuple(x) for x in result["loads"][-264:]] == suffix_loads'));
 check("actual logical copy charged",d.includes("expected_loads += visits * 160")&&d.includes("expected_stores += visits * 160"));
 check("real block counts and endops charged",d.includes('expected_ir += visits * len(instructions)')&&d.includes('expected_ir == result["instructions"]'));
 check("success source-preflight block census",d.includes('"all admission blocks and exact successful suffix present"'));
 check("separate-list observer limitation retained",d.includes("Ordering across separate memory/loan lists and complete preflight source-load order are not independently reconstructed."));
 const lexical=lex(d);
 check("lexical strings and brackets closed",lexical.groups_closed===true);
 return {
  schema:"heptakernel.task-aggregate-selected-request-source-driver.static-review.v1",
  status:"STATIC_CANDIDATE_ONLY_NOT_EXECUTED",checks:records.length,all_passed:true,
  checks_identity:identity(I.canonical(records)),inputs:Object.fromEntries(Object.keys(pins).map(k=>[k,identity(T[k])])),
  parent_edits:4,complete_helpers_preserved:15,original_IO_hash_stat_helpers:12,
  explicit_function_signatures:22,retained_default_signatures:19,removed_default_signatures:5,
  constructor_fixture_cases:102,constructor_expected_returns:97,ordinary_refusals:39,preentry_refusals:5,
  planned_gate_calls:58,planned_raw_attempts:160,planned_VM_calls:155,planned_VM_returns:155,planned_VM_parses:1,planned_stores:17632,
  planned_SOURCE_tests:3,planned_observer_synthetic_negatives:20,
  complete_write_suffix_per_success:{events:568,loads:264,stores:304},
  mathematical_trace_identities:identity(I.canonical(traces)),source_admission_cases:admission,
  unchanged_capacity:{instructions:65536,blocks:8192,frames:4,bytes:131072,lines:4096,functions:32,instructions_per_block:64,blocks_per_function:96,physical_parameters:16,public_physical_parameters:6},
  constructor_static_upper_bound:bound.constructor_static_upper_bound,gate_static_upper_bound:bound.gate_static_upper_bound,
  lexical_scan:lexical,actual_execution:actualScope,
  boundaries:["Only source text, complete inverse, original frozen reference data and exact output-byte arithmetic reviewed.",
   "The lexical check is not Python parsing, execution or HIA VM qualification.",
   "No returned context, actual output stream or SOURCE result was synthesized as execution evidence.",
   "The planned20 Python observer rejection tests have not executed.",
   "Complete preflight load order and cross-list memory/loan order remain the explicitly preserved observer boundary."]
 };
})
