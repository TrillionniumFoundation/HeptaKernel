(function reviewOwnerIrqSourceDriver(T,I){
"use strict";
const checks=[];function ck(n,v,detail=null){if(!v)throw Error(n);checks.push({name:n,pass:true,...detail===null?{}:{detail}});}
const eq=(a,b)=>I.canonical(a)===I.canonical(b),id=x=>I.identity(x);
const pins={parent_driver:"dab1e3e402de537571305db146d8e33cf0cf4cfa",driver:"c08396e29fcc02de9da023779c7cb2d816810019",inverse:"ae9e59c47a2470553feed3232e094b34b07ef8fe",author:"5c425ca2a93acaf81101ece345898b59e09d0c9a",subject:"1355fe8e4ce8daeb8a868452f459ee4cbcfa2799",abi:"53973c3f81b8c61092c85332a93b22db11d782b8",fixture:"310f65d3c0f751e471224b1440feeddb324141e2",vm:"7704818d957f205892305e6d6560899382b31ce8",parent_interface:"fd4796af8f42a7e1f74bffb497b884f26c20a0df",interface:"1b04885af6461518aa775a34aafcbf2924ed03fc",interface_inverse:"33f4a56a019deb8c790a7b7ebe94af018bfb6769",parent_checker:"3e0a190f3fa74411d0140d1c0b2f3917002c78ad"};
ck("exact12 input roles",eq(Object.keys(T).sort(),Object.keys(pins).sort()));
for(const[r,g]of Object.entries(pins))ck("whole actual input "+r,id(T[r]).git_blob===g);
const d=T.driver,p=T.parent_driver,inv=JSON.parse(T.inverse),abi=JSON.parse(T.abi),fixture=JSON.parse(T.fixture),iface=JSON.parse(T.interface),parentInterface=JSON.parse(T.parent_interface);
const built=eval(T.author)(p,T.subject,T.abi,T.fixture,T.vm,I);
ck("complete author driver replay",built.source===d);ck("complete author inverse replay",I.canonical(built.inverse)===T.inverse);
function inverse(parent,child,proof,n){
 ck(n+" whole pins",eq(proof.parent,id(parent))&&eq(proof.child,id(child)));
 let s=parent;for(const[i,e]of proof.edits.entries()){ck(n+" forward span "+i,e.count===1&&Number.isSafeInteger(e.position)&&e.position>=0&&s.slice(e.position,e.position+e.old.length)===e.old);s=s.slice(0,e.position)+e.new+s.slice(e.position+e.old.length);}ck(n+" whole forward",s===child);
 for(const[i,e]of [...proof.edits].reverse().entries()){ck(n+" reverse span "+i,s.slice(e.position,e.position+e.new.length)===e.new);s=s.slice(0,e.position)+e.old+s.slice(e.position+e.new.length);}ck(n+" whole reverse",s===parent);
}
inverse(p,d,inv,"driver7");ck("exact7 changes",inv.edits.length===7&&inv.status==="UNEXECUTED_SOURCE_CANDIDATE");
inverse(T.parent_interface,T.interface,JSON.parse(T.interface_inverse),"interface1");
function unit(s,n){const a=s.indexOf("def "+n+"(");if(a<0)throw Error(n);let b=s.indexOf("\ndef ",a+1),z=s.indexOf('\nif __name__ == "__main__":',a);if(b<0||z>=0&&z<b)b=z;return s.slice(a,b<0?s.length:b);}
const helpers=["require","canonical","unique_json","identity","stat_fields","exact_read","counter_delta","append_record","snapshot_backings","new_text","new_json","decode_hex","self_record"];
for(const n of helpers)ck("complete original helper "+n,unit(p,n)===unit(d,n));
ck("full13 retained helper declarations",eq(inv.retained_helpers.map(x=>x.name),helpers));
for(const h of inv.retained_helpers)ck("full helper proof "+h.name,h.text===unit(p,h.name)&&eq(h.identity,id(h.text)));
ck("readonly pure-scalar delta only",unit(d,"readonly_closure")===unit(p,"readonly_closure").replace('fn["effects"] == ("read", "trap")','set(fn["effects"]).issubset({"read", "trap"})'));
const lexical=(function lexical(s){
 const stack=[],pairs={")":"(","]":"[","}":"{"};let i=0,line=1,strings=0,comments=0;
 while(i<s.length){
  let c=s[i];
  if(c==="\n"){line++;i++;continue;}
  if(c==="#"){comments++;while(i<s.length&&s[i]!=="\n")i++;continue;}
  if(c==="'"||c==='"'){
   strings++;const q=c,triple=s.slice(i,i+3)===c.repeat(3),start=line;i+=triple?3:1;let done=false;
   while(i<s.length){
    if(s[i]==="\\"){i+=2;continue;}
    if(triple?s.slice(i,i+3)===q.repeat(3):s[i]===q){i+=triple?3:1;done=true;break;}
    if(s[i]==="\n"){if(!triple)throw Error("unescaped single-line string newline at "+start);line++;}
    i++;
   }
   if(!done)throw Error("unclosed string at "+start);
   continue;
  }
  if("([{".includes(c))stack.push(c);
  if(")]}".includes(c)){if(stack.pop()!==pairs[c])throw Error("unbalanced delimiter at "+line);}
  i++;
 }
 if(stack.length)throw Error("unclosed delimiters");
 return {lines:line,strings,comments};
});
ck("actual parent lexical helper retained",T.parent_checker.includes(lexical.toString()));
const lex=lexical(d);ck("Python finite string/delimiter scan only",true,lex);
ck("no process or backend",![/\bsubprocess\b/,/\bos\.(?:system|exec\w*|spawn\w*|fork)\s*\(/,/\b(?:socket|ctypes|cffi|mmap)\b/,/\bimport\s+(?:hepta|heptakernel)\b/,/\bexec_module\s*\(/].some(r=>r.test(d)));
ck("compile verified rawVM exactly once",(d.match(/exec\(compile\(raw\["vm"\]/g)||[]).length===1&&d.includes('dont_inherit=True), vm.__dict__)')&&d.includes('spec_from_loader("owner_irq_eligibility_source_vm", loader=None)'));
ck("one parse and one call site",(d.match(/vm\.parse\(/g)||[]).length===1&&(d.match(/vm\.run\(/g)||[]).length===1&&d.includes("result = vm.run(program, ENTRY, *roots)"));
const material=JSON.parse(d.match(/MATERIAL = (\{[\s\S]*?\n\})\n\nCOMPONENT_SIGNATURES/)[1]);
const basenames={subject:"task-owner-irq-eligibility-v1.hepta",vm:"aggregate-owner-source-vm.py",fixture:"task-owner-irq-eligibility-v1-cases.json",abi:"task-owner-irq-eligibility-v1-abi.json"};
for(const[r,n]of Object.entries(basenames)){const x=id(T[r]);ck("complete material "+r,eq(material[r],{basename:n,bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob}));}
ck("exact future input/material map",eq(material,iface.material));
const signatures={},subjectFunctions={};
for(const m of T.subject.matchAll(/^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(start\)\n[\s\S]*?^end(?=\n|$)/gm))subjectFunctions[m[1]]={text:m[0],parameters:m[2]?m[2].split(",").map(x=>x.split(":")[1]):[],result:m[3],effects:m[4].split(",")};
const sigbody=d.match(/COMPONENT_SIGNATURES = \{([\s\S]*?)\n\}/)[1],words=s=>[...s.matchAll(/"([^"]+)"/g)].map(x=>x[1]);
for(const m of sigbody.matchAll(/^    "(\w+)": \(\(([^)]*)\), "(\w+)", \(([^)]*)\)\),$/gm))signatures[m[1]]={parameters:words(m[2]),result:m[3],effects:words(m[4])};
ck("all7 ordered function signatures",eq(Object.keys(signatures),Object.keys(subjectFunctions))&&Object.keys(signatures).length===7);
for(const[n,f]of Object.entries(subjectFunctions))ck("exact signature "+n,eq(signatures[n],{parameters:f.parameters,result:f.result,effects:f.effects}));
const ENTRY="native_task_owner_irq_eligibility_v1";
function closure(n,seen=new Set()){if(seen.has(n))return seen;seen.add(n);const f=subjectFunctions[n];for(const m of f.text.matchAll(/call\([^)]*\) \{"function":"(\w+)"\}/g))closure(m[1],seen);return seen;}
const reachable=closure(ENTRY);ck("complete readonly seven-function closure",reachable.size===7&&[...reachable].every(n=>subjectFunctions[n].effects.every(e=>["read","trap"].includes(e))&&subjectFunctions[n].parameters.every(t=>t!=="mutbuf")));
function depth(n,path=[]){if(path.includes(n))throw Error("recursive source");const calls=[...subjectFunctions[n].text.matchAll(/call\([^)]*\) \{"function":"(\w+)"\}/g)].map(m=>m[1]);return 1+Math.max(0,...calls.map(c=>depth(c,[...path,n])));}
ck("depth3, public6 and original4 unchanged",depth(ENTRY)===3&&signatures[ENTRY].parameters.length*2===6&&d.includes('"active_frames": 4')&&d.includes('"public_physical_parameters": 6'));
const expectedCounts=JSON.parse(d.match(/EXPECTED_COUNTS = (\{[\s\S]*?\n\})\nIRQ_BOUND/)[1]);
const bound=JSON.parse(d.match(/^IRQ_BOUND = (\{.*\})$/m)[1]);
ck("per-call independent bound unchanged",eq(bound,{instructions:8160,blocks:1020,loads:1304,stores:0,active_frames:3})&&Object.keys(bound).every(n=>abi.bounds.conservative_per_call[n]===bound[n]));
ck("parent process constraints unchanged",eq(iface.ordinary_process_constraints,parentInterface.ordinary_process_constraints));
ck("parent seven output interface unchanged",eq(iface.critical_files,parentInterface.critical_files)&&eq(iface.output_rules,parentInterface.output_rules)&&iface.output_count===7&&iface.actual_results===null);
ck("new fixed create-only directory",d.includes('BASE_NAME = "task-owner-irq-eligibility-v1-source-r1"')&&d.includes('not output.exists() and not output.is_symlink()')&&d.includes('output.mkdir(mode=0o700, parents=False, exist_ok=False)'));
ck("both JSONL paths create only",d.includes('for name in ("observations", "checks"):')&&d.includes('(output / (name + ".jsonl")).open("x", encoding="utf-8", newline="\\n")'));
ck("original output digest block retained",(()=>{const a=p.indexOf('    for name, text in (("unittest.stdout.txt"'),z=p.indexOf('    plans = [x for x in attempts',a);return a>=0&&z>a&&d.includes(p.slice(a,z));})());
ck("actual exception before observe",d.indexOf('error = {"type": type(caught).__name__')<d.indexOf('append_record(handles["observations"]')&&d.indexOf('append_record(handles["observations"]')<d.indexOf('check = observe(program, reachable, case, record)'));
ck("actual exception exact fields and no fake context",d.includes('"message": str(caught), "traceback": traceback.format_exc()}')&&d.includes('record["exception"] = error')&&d.includes('record["failure_context_returned"] = False')&&d.includes('require(error is None, "unexpected actual exception preserved before observer")'));
ck("three planned unittest methods",(d.match(/            def test_\d\d_/g)||[]).length===3&&d.includes("outcome.testsRun == 3"));
ck("framework log is actual TextTestRunner",d.includes("unittest.TextTestRunner(stream=test_log, verbosity=2).run("));
ck("no nested gate/plan subject call",!d.includes("vm.run(program, PLAN")&&!d.includes("vm.run(program, CONSTRUCTOR")&&!d.includes("GATE_BOUND"));
for(const token of[
 '"stores"] == [] and result["loan_events"] == []',
 'result["active_loans_final"] == result["loans_started"] == result["loans_ended"] == 0',
 'type(result[key]) is int',
 'result["return"] == row["expected"]["status_u32"] and result["return"] < (1 << 32)',
 'guard["before_hex"] == guard["after_hex"] == wanted.hex()',
 'tuple(event) == ("load", root, offset, value)',
 'all(load[0] in load_functions for load in result["loads"])',
 'expected_loads == len(result["loads"])',
 '("oir_request_equal:start" in result["block_visits"]) == request_started',
 '("asr_frame_equal:start" in result["block_visits"]) == frame_started',
 '("oir_request_equal", 0, 160 + offset, inputs["binding"][160 + offset])',
 '("oir_request_equal", 1, offset, inputs["request"][offset])',
 '("asr_frame_equal", 2, offset, inputs["raw"][offset])',
 '("asr_frame_equal", 1, 144 + offset, inputs["request"][144 + offset])',
 '"parses": 0, "calls": 1, "returns": 1',
 '"loans_started": 0, "loans_ended": 0',
 'self.assertEqual(total["internal_calls"], sum(x["internal_calls"] for x in attempts))'
])ck("exact observer consumer "+token,d.includes(token));
const images={},referenced=new Set(),counts={},rows=[];let aliases=0,retained=0,requestBytes=0,frameBytes=0;
function decode(h){return Uint8Array.from(h.match(/../g)||[],x=>parseInt(x,16));}
function hex(b){return Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");}
function word(b,o){let x=0n;for(let i=7;i>=0;i--)x=(x<<8n)|BigInt(b[o+i]);return x;}
for(const[h,v]of Object.entries(fixture.images)){
 ck("complete materialized hex image "+h,v.hex_text_identity.git_blob===h&&eq(id(v.hex),v.hex_text_identity)&&v.hex.length===v.raw_bytes*2&&v.raw_bytes<=512&&/^[0-9a-f]*$/.test(v.hex));
 images[h]=decode(v.hex);
}
const names=["binding","request","raw"],concat=arrays=>{const out=new Uint8Array(arrays.reduce((n,x)=>n+x.length,0));let p=0;for(const a of arrays){out.set(a,p);p+=a.length;}return out;};
for(const[cno,c]of fixture.cases.entries()){
 const x={};for(const n of names){const h=c.input[n+"_image"];ck(c.id+" actual root "+n,!!images[h]);referenced.add(h);x[n]=images[h];}
 const status=c.expected.status_u32;ck(c.id+" strict u32 status",Number.isInteger(status)&&status>=0&&status<=11);
 counts[status]=(counts[status]||0)+1;
 ck(c.id+" expected zero write data scope",c.expected.stores===0&&c.expected.all_roots_unchanged&&!c.expected.physical_origin_proved&&!c.expected.real_irq_return_ready);
 const guards=[];
 if(c.input.layout){
  aliases++;const l=c.input.layout,back=images[l.backing_image];referenced.add(l.backing_image);
  const prefix=new Uint8Array(16+cno%8).fill(0xa5),physical=concat([prefix,back,new Uint8Array(17).fill(0xd5)]);
  for(const n of names){const v=l.views[n],o=prefix.length+v.offset;ck(c.id+" coherent full shared view "+n,v.length===x[n].length&&hex(physical.subarray(o,o+v.length))===hex(x[n]));guards.push({root:n,offset:o,readonly:true,backing_index:0,backing_identity:id(physical)});}
 }else for(const[i,n]of names.entries()){const prefix=new Uint8Array(16+(cno+i)%8).fill(0xa0+i),physical=concat([prefix,x[n],new Uint8Array(17).fill(0xd0+i)]);ck(c.id+" complete separate root "+n,hex(physical.subarray(prefix.length,prefix.length+x[n].length))===hex(x[n]));guards.push({root:n,offset:prefix.length,readonly:true,backing_index:i,backing_identity:id(physical)});}
 function prefix(a,at,b,bt,N){for(let i=0;i<N;i++)if(a[at+i]!==b[bt+i])return i+1;return N;}
 const rstarted=[0,6,7,8,9,10,11].includes(status),fstarted=[0,7,8,9,10,11].includes(status);
 const rq=rstarted?prefix(x.binding,160,x.request,0,304):0,fr=fstarted?prefix(x.raw,0,x.request,144,160):0;
 ck(c.id+" source-sized comparison prefixes",rq>=0&&rq<=304&&fr>=0&&fr<=160&&(!rstarted||x.binding.length===464&&x.request.length===304)&&(!fstarted||x.raw.length===160));
 if(c.id.startsWith("full-binding304/byte-"))ck(c.id+" explicit byte discriminant",rq===Number(c.id.split("-").at(-1))+1&&fr===0);
 if(c.id.startsWith("full-raw160/byte-"))ck(c.id+" explicit raw byte discriminant",rq===304&&fr===Number(c.id.split("-").at(-1))+1);
 if(status===0){
  const b=x.binding,derived=c.expected.derived,old=word(b,16),target=1-Number(old&1n);
  ck(c.id+" exact native-u64 derived data",derived.old_generation===String(old)&&derived.next_generation===String(old+1n)&&derived.binding_epoch===String(word(b,32))&&derived.target_physical_slot===target&&derived.target_logical_slot===String(word(b,72+8*target))&&derived.slot_cell_u64===String(word(b,56+8*target))&&derived.physical_frame_u64===String(word(b,88+8*target))&&derived.physical_stack_top_u64===String(word(b,104+8*target)));
 }
 if(c.origin.kind==="frozen-owner-plan-success")retained++;
 requestBytes+=rq;frameBytes+=fr;rows.push({ordinal:cno,id:c.id,status_u32:status,request_compare_bytes:rq,raw_compare_bytes:fr,guards});
}

ck("full782 identity/data rows",fixture.cases.length===782&&rows.length===782&&new Set(rows.map(x=>x.id)).size===782);
ck("full1082 finite images referenced",Object.keys(images).length===1082&&eq([...referenced].sort(),Object.keys(images).sort()));
ck("complete fixture status census",eq(counts,fixture.counts.by_status)&&eq(counts,expectedCounts.by_status)&&counts[0]===162&&782-counts[0]===620);
ck("all7 coherent shared-readonly layouts",aliases===7&&iface.planned.readonly_shared_backing_cases===aliases);
ck("all71 retained plan successes",retained===71&&fixture.retained_plan_successes===retained&&iface.planned.retained_original_plan_successes===retained);
const planned={cases:782,parse:1,calls:782,returns:782,stores:0,loans_started:0,loans_ended:0,data_eligible:162,ordinary_refusals:620,observer_negatives:22,tests:3};
ck("author planned exact counts",eq(built.planned,planned));
for(const[n,v]of Object.entries(planned))ck("interface planned "+n,iface.planned[n]===v);
ck("driver exact planned counts",eq(expectedCounts,{cases:782,ordinary_returns:782,data_eligible:162,ordinary_refusals:620,VM_calls:782,VM_returns:782,stores:0,loans_started:0,loans_ended:0,by_status:counts}));
ck("planned whole raw files",eq(iface.raw_files,[{name:"observations.jsonl",planned_rows:782},{name:"checks.jsonl",planned_rows:782}]));
const kinds=words(d.match(/                kinds = \(([\s\S]*?)\)\n                for kind in kinds:/)[1]);
const wantedKinds=["return-status","return-pointer","guard-byte","readonly-view","shared-provenance","root-length","load-byte","load-source","load-offset","request-order","raw-order","write-event","loan-event","fuel","active-frames","block-count","counter-call","counter-bool","extra-field","boolean-return"];
ck("20 successful-context planned observer mutations",eq(kinds,wantedKinds));
for(const n of ["shape-refusal/guard-byte","shape-refusal/fabricated-load"])ck("planned shape refusal observer mutation "+n,d.includes('"'+n+'"'));
ck("22 observer mutations do not call VM",!d.slice(d.indexOf("            def test_02_strict_observer"),d.indexOf("        with contextlib.redirect_stdout")).includes("vm.run("));
for(const n of ["instructions","blocks","internal_calls"])ck("global "+n+" equals actual per-call sum",d.includes('self.assertEqual(total["'+n+'"], sum(x["'+n+'"] for x in attempts))'));
ck("global load count is actual byte sum",d.includes('self.assertEqual(total["loads"], sum(x["ordered_load_bytes"] for x in attempts))'));
for(const n of ["same_plan_gate_precondition_proved","physical_origin_attested","owner_transaction_proved","IRQ_live_state_proved","real_irq_return_ready","native_or_guest_qualification","default_runtime_integrated"])ck("actual report keeps external boundary "+n,d.includes('"'+n+'": False'));
ck("all original global counters retained",eq(iface.global_counters.planned_exact,{parses:1,calls:782,returns:782,stores:0,loans_started:0,loans_ended:0}));
ck("report final after original output digests",d.indexOf('    new_json(output / "report.json", report)')>d.indexOf('    for path in sorted(output.iterdir()):'));
ck("raw exceptions preserved before observer",iface.failure_scope.includes("before observer")&&iface.failure_scope.includes("no context"));
ck("unexecuted and root-owned request",iface.status==="FROZEN_SOURCE_CANDIDATE_UNEXECUTED"&&iface.request_state==="NOT_ASSEMBLED_ROOT_OWNED"&&iface.actual_results===null&&Object.values(iface.qualification).every(v=>v===0||v===false));
return {
 schema:"heptakernel.task-owner-irq-source-driver.static-review.v1",
 status:"STATIC_PASS_SUBJECT_AND_SOURCE_DRIVER_UNEXECUTED",
 inputs:Object.fromEntries(Object.entries(T).map(([r,t])=>[r,id(t)])),
 checks,check_count:checks.length,python_lexical_scan:lex,
 complete_parent_inverse:{driver:7,interface:1,retained_python_units:13},
 actual_subject_shape:{functions:7,readonly_reachable_functions:7,depth:depth(ENTRY),public_physical_words:6,signatures},
 planned,
 fixture_reconstruction:{cases:rows.length,images:Object.keys(images).length,readonly_shared_backing_cases:aliases,retained_plan_successes:retained,by_status:counts,request_comparison_bytes:requestBytes,raw_comparison_bytes:frameBytes,comparison_loads:2*(requestBytes+frameBytes),rows},
 observer_negative_plan:{status:"PLANNED_NOT_EXECUTED",ids:[...wantedKinds,"shape-refusal/guard-byte","shape-refusal/fabricated-load"]},
 finite_scope:"Whole source derivation, exact original helpers, Python string/delimiter inspection, source signatures/call depth, complete frozen byte inputs/guards and finite comparison prefixes. No Python parser, VM, HIA, project test, compiler or machine execution.",
 limitations:iface.observer_limits,
 execution:{H:0,Python:0,VM:0,HIA:0,compiler:0,native:0,guest:0,producer:0,main:0},
 actual_source_result:null
};
})
