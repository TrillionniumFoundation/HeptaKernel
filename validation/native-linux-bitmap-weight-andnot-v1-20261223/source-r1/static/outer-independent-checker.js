(function reviewAndNot68Outer(T,I,workspace){
"use strict";
function checkAndNotOuterLineage(T,I,C) {
 const same=(a,b)=>I.canonical(a)===I.canonical(b),id=(s,w)=>{const x=I.identity(s,w.mode??420);return ["bytes","sha256","git_blob"].every(k=>x[k]===w[k])&&(w.mode===undefined||x.mode===w.mode);},proofs=[];
 for(const role of["prepare","auditor","bootstrap"]){const p=JSON.parse(T[role+"_inverse"]);let text=T["parent_"+role];C(id(text,p.parent_identity)&&id(T[role],p.candidate_identity),"full parent and candidate "+role);
  for(let i=0;i<p.edits.length;i++){const e=p.edits[i];C(Number.isSafeInteger(e.position)&&e.position>=0&&I.utf8(text.slice(0,e.position)).length===e.byte_position&&id(text,e.state_before)&&text.slice(e.position,e.position+e.old.length)===e.old,"forward span "+role+"/"+i);text=text.slice(0,e.position)+e.new+text.slice(e.position+e.old.length);C(id(text,e.state_after),"forward whole state "+role+"/"+i);}
  C(text===T[role],"forward whole equality "+role);
  for(let i=p.edits.length-1;i>=0;i--){const e=p.edits[i];C(id(text,e.state_after)&&text.slice(e.position,e.position+e.new.length)===e.new,"reverse span "+role+"/"+i);text=text.slice(0,e.position)+e.old+text.slice(e.position+e.new.length);C(id(text,e.state_before),"reverse whole state "+role+"/"+i);}C(text===T["parent_"+role],"reverse whole equality "+role);proofs.push({role,edits:p.edits.length,parent:p.parent_identity,candidate:p.candidate_identity});
 }
 function units(s){const a=s.split("\n"),out={};for(let i=0;i<a.length;i++){const m=/^( *)(?:def|class) (\w+)[(:]/.exec(a[i]);if(!m)continue;const indent=m[1].length;let e=i+1;for(;e<a.length;e++){if(a[e].trim()&&/^ */.exec(a[e])[0].length<=indent)break;}const rows=a.slice(i,e);while(rows.length&&!rows.at(-1).trim())rows.pop();out[(indent?"nested:":"top:")+m[2]]=rows.join("\n")+"\n";}return out;}
 const groups={prepare:["require","identity","stable","identity_fields","inventory","static_assignment","write_exact","dump","no_machine"],auditor:["require","identity","stable","inside","inventory","write_json","Audit"],bootstrap:["require","identity","no_machine","stable"]},retained=[];
 for(const[role,names]of Object.entries(groups)){const a=units(T[role]),p=units(T["parent_"+role]);for(const name of names){C(a["top:"+name]===p["top:"+name],"complete retained unit "+role+"/"+name);retained.push({role,name,identity:I.identity(a["top:"+name])});}}
 return{proofs,retained,helper_scope:"19 complete generic functions plus the full Audit class. Blank separators are accounted in the complete file inverse, not in the AST body boundary."};
}
function checkAndNotOuterRequests(T,I,workspace,C){
 const same=(a,b)=>I.canonical(a)===I.canonical(b),spec=JSON.parse(T.spec),proof=JSON.parse(T.request_inverse),slot=proof.private_slots[0];
 C(proof.private_slots.length===1&&I.sha256(I.utf8(workspace))===slot.sha256&&I.utf8(workspace).length===slot.bytes,"exact one private request slot");
 const restore=x=>typeof x==="string"?x.split(slot.marker).join(workspace):Array.isArray(x)?x.map(restore):x&&typeof x==="object"?Object.fromEntries(Object.entries(x).map(([k,v])=>[k,restore(v)])):x;
 const req={},fields=[];
 for(const p of proof.phases){const oldRaw=restore(p.parent_request_text_projection),raw=restore(p.candidate_request_text_projection),old=JSON.parse(oldRaw),now=JSON.parse(raw),edits=restore(p.complete_field_edits_projection);C(I.identity(oldRaw).git_blob===p.parent.git_blob&&I.identity(raw).git_blob===p.candidate.git_blob,"full original request identities "+p.phase);
  let state=JSON.parse(oldRaw);
  for(const e of edits){C(same(Object.keys(e).sort(),["key","new_present","new_value","old_present","old_value"].sort())&&Object.hasOwn(state,e.key)===e.old_present&&(!e.old_present||same(state[e.key],e.old_value)),"complete old field "+p.phase+"/"+e.key);if(e.new_present)state[e.key]=e.new_value;else delete state[e.key];}
  C(I.canonical(state)===raw,"whole field forward request "+p.phase);
  for(const e of [...edits].reverse()){C(Object.hasOwn(state,e.key)===e.new_present&&(!e.new_present||same(state[e.key],e.new_value)),"complete new field "+p.phase+"/"+e.key);if(e.old_present)state[e.key]=e.old_value;else delete state[e.key];}
  C(I.canonical(state)===oldRaw,"whole field reverse request "+p.phase);
  const changed=[...new Set([...Object.keys(old),...Object.keys(now)])].filter(k=>Object.hasOwn(old,k)!==Object.hasOwn(now,k)||!same(old[k],now[k])).sort();
  C(same(changed,p.changed_fields.slice().sort()),"all and only changed fields "+p.phase);
  for(const k of p.unchanged_fields)C(Object.hasOwn(old,k)&&Object.hasOwn(now,k)&&same(old[k],now[k]),"whole unchanged field "+p.phase+"/"+k);
  req[p.phase]={request:now,raw};fields.push({phase:p.phase,parent:p.parent,candidate:p.candidate,changed,unchanged:p.unchanged_fields});
 }
 const bindings={workspace,base:req.SOURCE.request.cwd,prep_key:req.PREP.request.idempotency_key,source_key:req.SOURCE.request.idempotency_key},texts={"prepare.py":T.prepare,"source-audit.py":T.auditor,"bootstrap.py":T.bootstrap,"selection-template.json":T.selection,"source-bundle.json":T.core_bundle};
 const a=eval(T.assembler)(spec,texts,bindings,I);
 C(!a.executed&&a.prep_request_raw===req.PREP.raw&&a.source_request_raw===req.SOURCE.raw,"pure assembly complete exacts");
 for(const p of["PREP","SOURCE"]){const r=req[p].request;C(r.host==="desktop"&&r.executable==="/usr/bin/python3"&&r.memory_max_bytes===1073741824&&r.nice===10&&r.timeout_seconds===(p==="PREP"?300:1200),"frozen original resources "+p);C(!Object.hasOwn(r,"cpu_quota_percent"),"omitted CPU "+p);}
 C(!Object.hasOwn(req.SOURCE.request,"stdin")&&req.PREP.request.stdin===a.stdin_raw&&I.utf8(a.stdin_raw).length<=1048576,"SOURCE stdin omitted / exact bounded PREP stdin");
 const payload=JSON.parse(a.stdin_raw);
 C(payload.files.length===3&&payload.files.map(x=>x.name).sort().join(",")==="prepare.py,selection.json,source-audit.py","three exact inline files");
 C(a.external_parts.length===2&&a.external_parts[0].identity.bytes===900000&&a.external_parts[1].identity.bytes===568582&&a.external_parts.map(x=>x.text).join("")===T.core_bundle,"two exact original slices");
 for(const p of a.external_parts)C(p.path===workspace+"/"+p.name&&p.identity.mode===384&&same(I.identity(p.text,384),p.identity),"complete physical source part "+p.name);
 const sel=JSON.parse(a.selection_raw),inputs=JSON.parse(a.predicted_inputs_raw);
 C(inputs.root===sel.root&&same(inputs.files,Object.fromEntries(sel.files.map(r=>[r.path,Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,r[k]]))]))),"entire exact predicted inputs");
 return{fields,computed:a.computed,parts:a.external_parts.map(x=>({name:x.name,identity:x.identity})),selection:sel,inputs,predicted_not_actual:true};
}
function checkAndNotOuterConsumers(T,I,C) {
 const same=(a,b)=>I.canonical(a)===I.canonical(b),B=JSON.parse(T.core_bundle),S=JSON.parse(T.selection),P=S.paths.fixture+"/";
 C(B.source_count===68&&Object.keys(B.files).length===68&&S.files.length===68,"actual68 source dictionary");
 for(const r of S.files){const f=B.files[r.path];C(f&&r.origin==="immutable_git_bundle"&&["bytes","sha256","git_blob","mode"].every(k=>r[k]===f[k]),"complete selected source "+r.path);}
 const expected={source_files:68,source_file_bytes:1346871,ast_modules:4,test_methods:20,linux_files:36,linux_definitions:16,HIA_functions:2,HIA_blocks:38,HIA_instructions:278,typed_parameters_max:15,physical_parameters_max:16,corpus:2042,goldens:220,manual_literals:44};
 C(same(S.expected_counts,expected),"complete measured count consumer contract");
 const A=JSON.parse(B.files[S.paths.abi].content),L=JSON.parse(B.files[S.paths.linux_lock].content),cost=JSON.parse(B.files[P+"static-cost.json"].content);
 C(A.schema==="heptakernel.native-linux-bitmap-weight-andnot-v1-abi.v1"&&L.schema==="heptakernel.native-linux-bitmap-weight-andnot-v1-linux-source-lock.v1"&&T.prepare.includes(JSON.stringify(A.schema))&&T.prepare.includes(JSON.stringify(L.schema)),"original flat ABI/lock consumer literals");
 for(const x of S.whole_inverse_contracts){const p=JSON.parse(B.files[P+x.path].content);C(p.edits.length===x.edits&&I.identity(B.files[P+x.parent].content).git_blob===p.parent_identity.git_blob&&I.identity(B.files[x.candidate].content).git_blob===p.candidate_identity.git_blob,"full inverse consumer "+x.path);}
 for(const x of S.complete_json_inverse_contracts){const p=JSON.parse(B.files[P+x.path].content);C(p.original_complete_text===B.files[P+x.parent].content&&p.candidate_complete_text===B.files[x.candidate].content&&p.whole_text_edit.position===0&&p.whole_text_edit.byte_position===0,"whole JSON consumer "+x.path);}
 C(cost.source_shape.functions===2&&cost.positive_normalized_domain_checks===65536&&cost.exports.length===2&&cost.exports.every(x=>same(x.maximum,{instructions:64563,blocks:6153,loads:8192,stores:0})),"true static-cost consumer fields");
 C(same(S.planned_counter_subset,{parses:12,calls:2444,returns:2438,stores:0,internal_calls:0})&&same(S.planned_observation_counts,{"corpus":2042,"goldens":220,"boundaries":172,"fuel-and-shift":6,"parser-refusals":9,"domain-refusals":22}),"six original list and counter plans");

 const py=Object.keys(B.files).filter(x=>x.endsWith(".py")),imports={};
 for(const p of py)imports[p]=[...B.files[p].content.matchAll(/^import (linux_bitmap_weight_andnot_v1_\w+)(?: as \w+)?$/gm)].map(m=>py.find(x=>x.endsWith("/"+m[1]+".py")));
 const todo=[S.paths.controls],seen=new Set();while(todo.length){const p=todo.pop();C(Boolean(imports[p]),"declared local import "+p);if(!seen.has(p)){seen.add(p);todo.push(...imports[p]);}}
 C(py.length===4&&seen.size===4&&py.every(x=>seen.has(x)),"complete four-module functional closure");
 const h=B.files[S.paths.hia].content,vm=B.files[S.paths.vm].content,control=B.files[S.paths.controls].content,a=T.auditor;
 const retLine=T.prepare.split("\n").find(x=>x.includes("ret = re.fullmatch"));
 C(h.split("\n").filter(x=>/^  ret\(/.test(x)).length===6&&retLine&&retLine.includes('r"ret\\((" + name + r")\\)"'),"all six actual ret(NAME) terminals match corrected consumer");
 C((a.match(/\.run\(suite\)/g)||[]).length===1&&a.includes("unittest.defaultTestLoader.loadTestsFromTestCase(control_class)")&&a.includes('getattr(module, "WeightAndNotControls")')&&!a.includes("module.main("),"single frozen unittest suite; no project main assumption");
 C(a.includes('all(value == 0 for value in module.vm.COUNTERS.values())')&&a.includes('suite.countTestCases() == 20')&&a.includes('methods_before == sorted(selection["test_methods"])'),"zero pre-suite counters and complete20 methods");
 C(a.indexOf('audit.phase = "suite"')<a.indexOf("module = importlib.import_module(MODULE)")&&a.indexOf("sys.addaudithook(audit)")<a.indexOf("module = importlib.import_module(MODULE)"),"audit installed before project import");
 const fields=["label","entry","raw_nbits","raw_right_offset","before","after","return","required_bytes","instructions","blocks","loads","stores"];
 C(fields.every(k=>control.includes('"'+k+'"')&&a.includes('row["'+k+'"]')),"all actual observation fields consumed");
 C(a.includes('data.hex() == row["before"] == row["after"]')&&a.includes('type(row["loads"]) is list')&&a.includes('row["stores"] == []')&&a.includes('event[1] == offset')&&a.includes('event[2] == data[offset]'),"complete readonly roots and ordered loads");
 C(a.includes('for row in rows:')&&a.includes('json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False)')&&a.includes('raw.count(b"\\n") == len(rows)'),"all existing raw records serialized");
 C(a.includes("result.testsRun")&&a.includes("len(result.failures)")&&a.includes("len(result.errors)")&&a.includes("len(result.skipped)")&&a.includes('test.id(), "traceback": detail')&&a.includes("not result.skipped"),"real unittest result and full failure details");
 C(a.includes("Actual outer-runner serialization of the unittest result, not a pre-existing project main() report")&&a.includes("not audit.forbidden and before == after == expected"),"accurate inner report origin and outer fail-closed gate");

 C(vm.indexOf('COUNTERS["calls"] += 1')>vm.indexOf("supplied_args.append(checked_value(value, typ))")&&vm.indexOf('COUNTERS["instructions"] += 1')<vm.indexOf('require(context["instructions"] <= limit')&&vm.indexOf('COUNTERS["blocks"] += 1')<vm.indexOf('require(context["blocks"] <= BLOCK_FUEL'),"validation and counters preserve failed attempts");
 const perProfile={exact_instruction:{instructions:177,blocks:21,loads:16},short_instruction:{instructions:177,blocks:21,loads:16},exact_block:{instructions:177,blocks:21,loads:16},short_block:{instructions:173,blocks:21,loads:16},checked_shift:{instructions:16,blocks:4,loads:0}},sum={instructions:0,blocks:0,loads:0};
 for(const r of Object.values(perProfile))for(const k of Object.keys(sum))sum[k]+=2*r[k];
 C(same(sum,{instructions:1440,blocks:176,loads:128})&&a.includes('totals["instructions"] + 1440')&&a.includes('totals["blocks"] + 176')&&a.includes('totals["loads"] + 128'),"independent exact counter residuals");
 C(a.includes('("instructions", "blocks", "checked-shift")')&&a.includes("[[entry, limit] for limit in")&&["instructions","blocks","checked-shift"].every(x=>control.includes('"limit": "'+x+'"')),"actual nonreturn vocabulary and order");
 C(T.bootstrap.includes('after_raw == item["raw"]')&&T.bootstrap.includes('item["before_version"] == after_version')&&T.bootstrap.includes('external = BASE.parent / part["name"]')&&T.bootstrap.includes("not BASE.exists()"),"exact readonly external parts and full versions / fresh output");
 C(T.prepare.includes('"idempotency_key": selection["future_source_key"]')&&T.prepare.includes('dump(output / "future-source-request.json", source_request)'),"future key and actual inputs hash binding");
 return{imports,ret_consumer:retLine.trim(),counter_derivation:{perProfile,two_profile_residual:sum,parses:12,calls:2444,returns:2438,nonreturns:6},topology:{PREP_critical:5,PREP_durables:13,SOURCE_critical:5,SOURCE_durables:12,raw_streams:6,inner_report_origin:"actual outer unittest result serialization"}};
}
const checks=[],C=(pass,label)=>{if(!pass)throw Error(label);checks.push({label,pass:true});};
const p=JSON.parse(T.narrow_inverse);C(p.edits.length===1,"one exact old-HOLD reader repair");const e=p.edits[0];C(I.identity(T.old_prepare).git_blob===p.parent_identity.git_blob&&I.identity(T.prepare).git_blob===p.candidate_identity.git_blob,"old and corrected reader whole identities");C(T.old_prepare.slice(e.position,e.position+e.old.length)===e.old,"narrow original span");C(T.old_prepare.slice(0,e.position)+e.new+T.old_prepare.slice(e.position+e.old.length)===T.prepare,"narrow complete forward");C(T.prepare.slice(e.position,e.position+e.new.length)===e.new&&T.prepare.slice(0,e.position)+e.old+T.prepare.slice(e.position+e.new.length)===T.old_prepare,"narrow complete reverse");
const lineage=checkAndNotOuterLineage(T,I,C),requests=checkAndNotOuterRequests(T,I,workspace,C),consumers=checkAndNotOuterConsumers(T,I,C);
return{schema:"heptakernel.andnot68-independent-outer-peer.v1",status:"STATIC_NO_CONCRETE_BLOCKER_IN_REVIEWED_SCOPE",inputs:Object.fromEntries(Object.entries(T).map(([k,v])=>[k,I.identity(v)])),check_count:checks.length,checks,lineage,requests:{fields:requests.fields,computed:requests.computed,parts:requests.parts,predicted_not_actual:true},consumers,old_hold_preserved:"fdecd23fcd438eb8e4df13f091cc18eeb5d4d28f",blocker_diagnostic:"badfb820754e2ba04b7423cf35a1dcb83dbedbe6",core_peer:"56ef17e8ad1bd0cd23079c1d987f0c83491d0f1c",execution:{H:0,stage:0,producer:0,main:0,Python:0,HIA:0,VM:0,compiler:0,native:0},scope:"Pure JS request assembly, complete original-text inverses and independent source consumer inspection. No candidate project or Python execution; author large replayer not run."};
})
