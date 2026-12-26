(function reviewSelectedRequestSourceDriver(T,I){
"use strict";
const checks=[], details={};
function check(name,ok){if(!ok)throw Error(name);checks.push(name);}
function id(t,w,name){const a=I.identity(t);check(name+" bytes",a.bytes===w.bytes);check(name+" SHA256",a.sha256===w.sha256);check(name+" Git",a.git_blob===w.git_blob);return a;}
function count(s,n){return s.split(n).length-1;}
function body(s,name){const m=new RegExp("^def "+name+"\\(","m").exec(s);if(!m)throw Error("missing definition "+name);const rest=s.slice(m.index),n=/\n(?:def |if __name__)/.exec(rest);return rest.slice(0,n?n.index:rest.length).trimEnd()+"\n";}
function has(name,text,needle){check(name,text.includes(needle));}
function before(name,text,a,b){const x=text.indexOf(a),y=text.indexOf(b);check(name,x>=0&&y>x);}
function bytes(h){check("complete finite lowercase hex "+checks.length,typeof h==="string"&&/^(?:[0-9a-f]{2})*$/.test(h));return Uint8Array.from(h.match(/../g)||[],x=>parseInt(x,16));}
function eq(a,b){return a.length===b.length&&a.every((v,i)=>v===b[i]);}
function hex(a){return [...a].map(x=>x.toString(16).padStart(2,"0")).join("");}
function word(a,o){let n=0n;for(let j=7;j>=0;j--)n=(n<<8n)|BigInt(a[o+j]);return n;}
function put(a,o,n){check("full u64 "+checks.length,n>=0n&&n<(1n<<64n));for(let j=0;j<8;j++)a[o+j]=Number(n>>BigInt(j*8)&255n);}
const D=T.driver,P=T.parent_driver,S=T.subject,V=T.vm,A=JSON.parse(T.abi),F=JSON.parse(T.fixture),proof=JSON.parse(T.inverse);
id(D,proof.candidate,"candidate driver");id(P,proof.parent,"actual parent driver");
check("exact four complete edits",proof.edit_count===4&&proof.edits.length===4);
let s=P;
for(const [n,e] of proof.edits.entries()){
 check("inverse ordinal "+n,e.ordinal===n);
 id(s,e.before_state,"intermediate before "+n);
 check("ASCII exact offset "+n,/^[\x00-\x7f]*$/.test(s)&&Number.isSafeInteger(e.utf8_offset)&&e.utf8_offset>=0);
 check("whole old span "+n,s.slice(e.utf8_offset,e.utf8_offset+e.before.length)===e.before);
 check("unique old span "+n,count(s,e.before)===1);
 s=s.slice(0,e.utf8_offset)+e.after+s.slice(e.utf8_offset+e.before.length);
 id(s,e.after_state,"intermediate after "+n);
}
check("complete forward equality",s===D);
for(const [n,e] of [...proof.edits].reverse().entries()){
 check("whole new span "+n,s.slice(e.utf8_offset,e.utf8_offset+e.after.length)===e.after);
 s=s.slice(0,e.utf8_offset)+e.before+s.slice(e.utf8_offset+e.after.length);
 id(s,e.before_state,"reverse state "+n);
}
check("complete reverse parent equality",s===P);
const io=["require","canonical","unique_json","identity","stat_fields","exact_read","counter_delta","append_record","snapshot_backings","new_text","new_json","decode_hex"];
details.unchanged_definitions={};
for(const name of [...io,"readonly_closure","observe","self_record"]){
 const b=body(P,name);check("whole retained definition "+name,b===body(D,name));
 details.unchanged_definitions[name]=I.identity(b);
}
const material=JSON.parse(D.slice(D.indexOf("MATERIAL = {")+11,D.indexOf("\n\nCOMPONENT_SIGNATURES")));
check("four exact canonical material roles",I.canonical(Object.keys(material))===I.canonical(["subject","vm","fixture","abi"]));
for(const r of Object.keys(material)){id(T[r],material[r],"material "+r);check("leaf basename "+r,/^[a-zA-Z0-9._-]+$/.test(material[r].basename));}
check("same VM original parent pin",P.includes(material.vm.git_blob)&&P.includes(material.vm.sha256));
const sigText=D.slice(D.indexOf("COMPONENT_SIGNATURES ="),D.indexOf("\ndef require"));
function signatures(text){const out={};for(const m of text.matchAll(/^\s*"([^"]+)": \(\(([^)]*)\), "([^"]+)", \(([^)]*)\)\),/gm)){out[m[1]]={parameters:[...m[2].matchAll(/"([^"]+)"/g)].map(x=>x[1]),result:m[3],effects:[...m[4].matchAll(/"([^"]+)"/g)].map(x=>x[1])};}return out;}
const sig=signatures(sigText),original=signatures(V.slice(V.indexOf("SIGNATURES ="),V.indexOf("INSTRUCTION_FUEL =")));
const headers=[...S.matchAll(/^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)/gm)];
check("22 source headers and explicit signatures",headers.length===22&&Object.keys(sig).length===22);
check("exact source signature order",headers.every((x,i)=>x[1]===Object.keys(sig)[i]));
for(const h of headers)check("full signature "+h[1],I.canonical(sig[h[1]])===I.canonical({parameters:h[2].split(",").filter(Boolean).map(x=>x.split(":")[1]),result:h[3],effects:h[4].split(",")}));
const removed=["native_task_aggregate_owner_check_v1","native_task_aggregate_rearm_plan_v1","gao_new_frame","gao_request_tail","tr_rearm_check"];
check("24 original signatures",Object.keys(original).length===24);
for(const name of removed){check("removed only from new map "+name,name in original&&!(name in sig));delete original[name];}
check("19 retained signatures",Object.keys(original).length===19);
for(const name of Object.keys(original))check("same original signature "+name,I.canonical(original[name])===I.canonical(sig[name]));
check("two exports exact source order",S.split("\n")[1]==="exports(native_task_aggregate_selected_frame_v1,native_task_aggregate_selected_request_v1)");
const main=body(D,"main");
for(const [name,needle] of [
 ["two CLI args",'require(len(argv) == 2'],
 ["isolated fresh output leaf",'output.name == BASE_NAME'],
 ["no prior output",'not output.exists() and not output.is_symlink()'],
 ["private umask",'os.umask(0o077)'],
 ["exclusive output mkdir",'output.mkdir(mode=0o700, parents=False, exist_ok=False)'],
 ["explicit frozen raw compile",'exec(compile(raw["vm"], str(input_dir / MATERIAL["vm"]["basename"]), "exec",\n                     dont_inherit=True), vm.__dict__)'],
 ["loader has no executable path",'spec_from_loader("aggregate_selected_request_source_vm", loader=None)'],
 ["exact original caps",'vm.INSTRUCTION_FUEL == 65536 and vm.BLOCK_FUEL == 8192'],
 ["full source bound map",'"typed_parameters": 16, "physical_parameters": 16,\n                    "public_physical_parameters": 6, "active_frames": 4'],
 ["source decode ASCII",'source = raw["subject"].decode("ascii")'],
 ["one parse exact full source",'program = vm.parse(source, signatures=signatures, exports=exports)'],
 ["independent constructor entry",'result = vm.run(program, CONSTRUCTOR, *roots)'],
 ["independent gate entry",'gate_result = vm.run(program, ENTRY, *gate_roots)'],
 ["real exception type/message/traceback",'"message": str(caught), "traceback": traceback.format_exc()'],
 ["no constructed failed context",'record["failure_context_returned"] = False'],
 ["raw observations created only",'(output / (name + ".jsonl")).open("x", encoding="utf-8", newline="\\n")'],
 ["original context guards after call",'guard["after_hex"] = bytes(full).hex()'],
 ["actual original counters",'delta = counter_delta(vm.COUNTERS, before_counts)'],
 ["shared complete physical backing",'backing.append(full)\n                                roots.append(vm.RootView(full'],
 ["separate guarded roots",'full = bytearray(prefix + payloads[name] + bytes([0xD0 + index]) * 17)'],
 ["readonly postcondition views",'vm.RootView(root.backing, root.offset, root.length, readonly=True)'],
 ["three source tests gate",'outcome.testsRun == 3'],
 ["returned failures remain FAIL",'return 0 if passed else 1'],
 ["exact interpreter logs",'unittest.TextTestRunner(stream=test_log, verbosity=2)'],
 ["actual full output hashes",'files[path.name] = {"path": str(path), "identity": identity(raw), "mode": 384'],
 ["report create-only",'new_json(output / "report.json", report)'],
 ["no physical provenance claim",'"physical_origin_attested": False, "hardware_tls_installed": False'],
 ["no new machine claim",'"native_or_guest_qualification": False, "default_runtime_integrated": False']
 ])has(name,main,needle);
before("all input pin reads before VM compile",main,'raw[role], records[role] = exact_read','exec(compile(raw["vm"]');
before("counters baseline precedes parse",main,'initial = dict(vm.COUNTERS)','program = vm.parse');
before("actual constructor record precedes observer",main,'"phase": "constructor", "call_ordinal": call_ordinal','check = observe_admission');
before("actual gate record precedes observer",main,'"phase": "gate", "call_ordinal": call_ordinal','check = observe(program');
before("failed or refused constructor cannot reach gate",main,'if row["expected"]["kind"] != "REQUEST_READY":\n                            continue','gate_result = vm.run');
before("close raw handles before output metadata",main,'handle.close()','for path in sorted(output.iterdir())');
check("one exact parse site",count(main,"vm.parse(")===1);
check("exactly two non-looping invocation sites",count(main,"vm.run(")===2);
check("no loader second read",!D.includes("exec_module(")&&!D.includes("SourceFileLoader"));
const imports=D.split("\n").filter(x=>/^import |^from /.test(x));
check("stdlib-only fixed imports",I.canonical(imports)===I.canonical(["import contextlib","import copy","import hashlib","import importlib.util","import io","import json","import os","from pathlib import Path","import re","import stat","import sys","import traceback","import unittest"]));
check("no subprocess/network/native code API",!/\b(?:subprocess|ctypes|socket|multiprocessing|requests)\b/.test(D));
check("no chmod/unlink/truncate/replace/system/execv action",!/\bos\.(?:chmod|unlink|remove|replace|system|execv|spawn)\s*\(/.test(D));
check("three actual method definitions",I.canonical([...D.matchAll(/^\s+def (test_\w+)\(/gm)].map(m=>m[1]))===I.canonical(["test_00_exact_component","test_01_complete_frozen_cases","test_02_observer_rejections_and_census"]));
for(const n of [102,97,58,5,155,17632])check("planned census literal retained "+n,main.includes(String(n)));
const O=body(D,"observe_constructor"),B=body(D,"constructor_backings"),E=body(D,"observe_admission");
for(const [name,needle] of [
 ["whole shared backing capture equality","physical_before[backing] == before and physical_after[backing] == after"],
 ["actual shared displacement",'views[0]["offset"] - layout["authority_offset"] =='],
 ["whole after backing equality","bytes(expected_after[key]) == physical_after[key]"],
 ["whole authority unchanged",'== inputs["authority"]'],
 ["full before root equality","before[at:at + size] == inputs[name]"],
 ["guard spans","at + size + 17 <= len(before)"]
 ])has(name,B,needle);
for(const [name,needle] of [
 ["exact all304 stores",'[tuple(x) for x in result["stores"]] == wanted_stores'],
 ["ordinary refused stores empty",'if ready else []'],
 ["all ordered bytes",'observed_stores == wanted_stores and bytes(replay_output) == wanted_output'],
 ["only immutable authority loads",'root == 0 and 0 <= offset < len(inputs["authority"])'],
 ["only output stores",'root == 1 and 0 <= offset < len(replay_output)'],
 ["source operation site",'fn == CONSTRUCTOR and block == "frame"'],
 ["actual bulk copy loads",'expected_loads += visits * 160'],
 ["actual bulk copy stores",'expected_stores += visits * 160'],
 ["source scalar writer",'fn == "tw_write" and block == "byte"'],
 ["all block IR charge",'expected_ir += visits * len(instructions)'],
 ["all block terminals",'expected_blocks += visits'],
 ["frame upper bound",'1 <= result["active_frames_max"] <= 3'],
 ["independent gate excluded",'ENTRY not in reachable and "asr_frame_equal" not in reachable'],
 ["zero unfinished loans",'result["active_loans_final"] == 0'],
 ["exact ordered loan list",'[tuple(x) for x in result["loan_events"]] == wanted_loans'],
 ["successful full memory suffix",'[tuple(x) for x in result["memory_events"][first_store:]] == suffix'],
 ["successful full labelled load suffix",'[tuple(x) for x in result["loads"][-264:]] == suffix_loads'],
 ["complete prefix before write",'all(event[0] == "load" for event in result["memory_events"][:first_store])'],
 ["all refusal write sites absent",'key.startswith("tw_write:") or'],
 ["ordinary errno exact exit",'visits_by_block.get(CONSTRUCTOR + ":" + terminal) == 1']
 ])has(name,O,needle);
has("admission exact real ValueError",E,'error["type"] == "ValueError" and error["module"] == "builtins"');
has("admission no failed context",E,'record["failure_context_returned"] is False');
has("admission all original counters zero",E,'record["counter_delta"] == zero');
before("VM permissions before admission counter",V,'"mutable public backing permission"','COUNTERS["calls"] += 1');
before("VM overlap before admission counter",V,'_disjoint(supplied_args, types)','COUNTERS["calls"] += 1');
has("VM exact overlap error",V,'"runtime exclusive roots overlap"');
const copyStart=V.indexOf('elif kind in ("copy_range", "fill_range")'),copyEnd=V.indexOf('elif kind in ("branch", "jump")',copyStart),bulk=V.slice(copyStart,copyEnd);
before("complete source range before copy loop",bulk,'_range(source, src_offset, size)','for index in range(size)');
before("copy perbyte load before store",bulk,'context["memory_events"].append(("load"','context["memory_events"].append(("store"');
check("copy reads each live source byte inside loop",bulk.indexOf("for index in range(size)")<bulk.indexOf("byte = source.backing["));
const fields=A.request_format.fields;
check("exact 18 u64 ABI words",fields.length===18&&fields.every((f,i)=>f.offset===8*i&&f.bytes===8&&f.type==="u64_le"));
check("separate gate depth four",A.composition.frozen_gate_frames===4&&A.composition.constructor_frames===3);
check("same fixed core source",A.source.identity.git_blob===I.identity(S).git_blob);
check("original fixture pin",A.planned_SOURCE.fixture.git_blob===I.identity(T.fixture).git_blob);
const census={cases:0,constructor_returns:0,argument_refusals:0,requests_ready:0,ordinary_refusals:0,gate_calls:0,vm_calls:0,stores:0,raw_records:0,shared:0,adjacent_success:0};
const rows=[];let aboveSafe=0;
for(const [ordinal,row] of F.cases.entries()){
 check("complete case ordinal "+ordinal,row.ordinal===ordinal);
 const a=bytes(row.input.authority_hex),o=bytes(row.input.output_hex),layout=row.layout;
 id(a,row.input_identity.authority,"authority "+ordinal);id(o,row.input_identity.output,"output "+ordinal);
 const shared=!!(layout&&layout.same_backing),ro=!!(layout&&layout.output_readonly);
 let overlap=false,backings,views;
 if(shared){
  const payload=bytes(row.shared_backing_hex),prefix=16+ordinal%8,full=new Uint8Array(prefix+payload.length+17);full.fill(0xA5,0,prefix);full.set(payload,prefix);full.fill(0xD5,prefix+payload.length);
  backings=[full,full];views=[{backing:0,offset:prefix+layout.authority_offset,length:a.length},{backing:0,offset:prefix+layout.output_offset,length:o.length}];
  check("coherent shared authority "+ordinal,eq(payload.slice(layout.authority_offset,layout.authority_offset+a.length),a));
  check("coherent shared output "+ordinal,eq(payload.slice(layout.output_offset,layout.output_offset+o.length),o));
  overlap=a.length>0&&o.length>0&&layout.authority_offset<layout.output_offset+o.length&&layout.output_offset<layout.authority_offset+a.length;
  census.shared++;
 }else{
  backings=[a,o].map((b,i)=>{const p=16+(ordinal+i)%8,t=new Uint8Array(p+b.length+17);t.fill(0xA0+i,0,p);t.set(b,p);t.fill(0xD0+i,p+b.length);return t;});
  views=[a,o].map((b,i)=>({backing:i,offset:16+(ordinal+i)%8,length:b.length}));
 }
 const denied=ro||overlap;
 check("pre-entry classification "+ordinal,(row.expected.kind==="ARGUMENT_REFUSAL")===denied);
 census.cases++;census.raw_records++;
 let after=backings.map(b=>Uint8Array.from(b)),events=[],loads=[],out=o;
 if(denied){
  census.argument_refusals++;
  check("refusal not errno "+ordinal,row.expected.return_u64===null&&row.expected.stores===0&&row.expected.output_hex===hex(o));
 }else{
  census.constructor_returns++;census.vm_calls++;
  if(row.expected.kind==="REQUEST_READY"){
   census.requests_ready++;census.gate_calls++;census.vm_calls++;census.raw_records++;census.stores+=304;
   check("successful exact root sizes "+ordinal,a.length===1960&&o.length===304);
   const slot=word(a,24),which=slot===0n?"parent":"child",frame=slot===0n?320:480;check("ready valid slot "+ordinal,slot===0n||slot===1n);
   out=new Uint8Array(304);
   for(const f of fields){
    let n;if(f.offset===80)n=word(a,1744)+BigInt(frame);else if(f.aggregate_offsets)n=word(a,f.aggregate_offsets[which]);else n=BigInt(f.exact);
    put(out,f.offset,n);if(n>BigInt(Number.MAX_SAFE_INTEGER))aboveSafe++;
    if(f.aggregate_offsets){const at=f.aggregate_offsets[which];for(let j=0;j<8;j++){events.push(["load",0,at+j,a[at+j]]);loads.push(["gao_read",0,at+j,a[at+j]]);}}
    for(let j=0;j<8;j++)events.push(["store",1,f.offset+j,out[f.offset+j]]);
   }
   out.set(a.slice(frame,frame+160),144);
   for(let j=0;j<160;j++){events.push(["load",0,frame+j,a[frame+j]],["store",1,144+j,a[frame+j]]);loads.push(["native_task_aggregate_selected_request_v1",0,frame+j,a[frame+j]]);}
   check("all expected304 output bytes "+ordinal,hex(out)===row.expected.output_hex);
   check("independent numeric return "+ordinal,row.expected.return_u64===(word(a,1744)+BigInt(frame)).toString()&&row.expected.gate_return_u64===row.expected.return_u64);
   check("exact successful suffix lengths "+ordinal,events.length===568&&loads.length===264&&events[0][0]==="store");
   const stores=events.filter(x=>x[0]==="store");
   check("full ordered store range "+ordinal,stores.length===304&&stores.every((x,i)=>x[1]===1&&x[2]===i&&x[3]===out[i]));
   const physical=shared?[after[0],after[0]]:after;physical[1].set(out,views[1].offset);after=physical;
   check("whole authority physically unchanged "+ordinal,eq(after[0].slice(views[0].offset,views[0].offset+a.length),a));
   for(let j=0;j<backings.length;j++){const beforeBytes=backings[j],afterBytes=after[j];check("all guard bytes unchanged "+ordinal+"/"+j,beforeBytes.every((v,i)=>(shared||j===1)&&i>=views[1].offset&&i<views[1].offset+304||v===afterBytes[i]));}
   if(shared)census.adjacent_success++;
   const changed=events.map(x=>x.slice()),at=changed.findIndex((x,i)=>i>0&&x[0]==="load");
   [changed[at],changed[at+1]]=[changed[at+1],changed[at]];
   check("joint reordered write-suffix records discriminated "+ordinal,I.canonical(changed)!==I.canonical(events));
  }else{
   census.ordinary_refusals++;
   check("ordinary zero-write result "+ordinal,row.expected.kind==="REFUSE"&&row.expected.stores===0&&row.expected.output_hex===hex(o)&&["18446744073709551594","18446744073709551611","18446744073709551605"].includes(row.expected.return_u64));
  }
 }
 rows.push({ordinal,id:row.id,kind:row.expected.kind,shared,readonly:ro,overlap,planned_return:row.expected.return_u64,planned_stores:row.expected.stores,output_identity:I.identity(out),planned_successful_write_suffix_identity:events.length?I.identity(I.canonical(events)):null});
}
check("complete102 constructor attempts",census.cases===102);
check("97 ordinary returns and5 pre-entry",census.constructor_returns===97&&census.argument_refusals===5);
check("58success39ordinaryrefusal",census.requests_ready===58&&census.ordinary_refusals===39);
check("58gate and155calls",census.gate_calls===58&&census.vm_calls===155);
check("160 actual-attempt records planned",census.raw_records===160);
check("17632 actual stores planned",census.stores===17632);
check("8 coherent shared layouts",census.shared===8);
check("full u64 above JS safe integer",aboveSafe>0);
check("20 synthetic observer negatives planned",9+8+1+2===20&&main.includes('self.assertEqual(len(negative_checks), 20)'));
for(const name of ["write-suffix-order","ordinary-refusal/output-mutation","fabricated-context","charged-call"])has("necessary negative source "+name,main,name);
return{
 schema:"heptakernel.selected-request-source-driver-independent-review.v1",
 status:"STATIC_CONTRACT_PASS_SOURCE_EXECUTION_PENDING",checks:checks.length,check_names:checks,
 inputs:Object.fromEntries(Object.entries(T).map(([r,t])=>[r,I.identity(t)])),
 unchanged_definitions:details.unchanged_definitions,
 signatures:sig,fixture_census:census,successful_words_above_JS_safe_integer:aboveSafe,
 finite_case_details:rows,planned_tests:3,planned_observer_negatives:20,
 original_exception_boundary:"Actual exception type/module/message/traceback and complete backings/counter delta are appended before observation. No failed context is fabricated. A failing constructor cannot execute its gate postcondition.",
 observer_boundary:"Complete physical backing bytes, full304 output, ascending store sequence, complete568-event successful write suffix, labelled loads and actual-block counters, exact ledger loan list. Complete preflight load order and ordering across independent memory/loan lists are not reconstructed.",
 resource_boundary:"The driver preserves interpreter65536/8192/four-frame and source text/parameter caps. Ordinary OS process resource enforcement is supplied by the root-frozen request and is not implemented or newly claimed by this source file.",
 outputs:{files:["inputs.json","observations.jsonl","checks.jsonl","unittest.stdout.txt","unittest.stderr.txt","unittest.log","report.json"],reported_pre_report_files:6,expected_rows_per_jsonl:160},
 concrete_blockers:[],
 limitations:["This checker does not execute Python, parse with the component parser, interpret HIA, or synthesize a successful VM context.","Finite expected-output and suffix arithmetic does not replace the future SOURCE155-call execution.","The unchanged parent gate observer remains byte-identical; its already documented observation limits remain.","Native alias checking, physical provenance, TLS installation and default runtime integration are not qualified."],
 execution:{H:0,Python:0,VM:0,HIA:0,compiler:0,native:0,guest:0,process:0,main:0}
};
})