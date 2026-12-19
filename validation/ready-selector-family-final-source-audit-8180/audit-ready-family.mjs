// SPDX-License-Identifier: MIT
// Fresh source-data audit; no HIA evaluation, old helpers, compiler, or target calls.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
const ROOT="/tmp/heptakernel-8180-ready-final-scope-r-01";
const CONTRACT_PIN={"bytes":12836,"sha256":"b9d7cd05fe7e441dac537bf04a27b534502f90b2ad66140c8e2bbacee19850a6","git_blob":"3e3503409c1f67cbc9acd3da7f3b466888ef304f"};
const IDENT=/^[A-Za-z_][A-Za-z0-9_]*$/;
const TYPES=new Set(["bool","u8","u16","u32","u64","i8","i16","i32","i64","buf","mutbuf"]);
const EFFECTS=new Set(["privilege","atomic","read","write","trap"]);
const seen=new Map();
function need(ok,message){if(!ok)throw new Error(message);}
function id(raw){const b=typeof raw==="string"?Buffer.from(raw,"ascii"):raw;return {bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0","ascii")).update(b).digest("hex")};}
function same(a,b){return JSON.stringify(a)===JSON.stringify(b);}
function pin(row){return {bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob};}
function read(file,expected=null,cap=2<<20){
 need(path.isAbsolute(file),"absolute data path");
 for(let p=file;;p=path.dirname(p)){need(!fs.lstatSync(p).isSymbolicLink(),"symlink component");if(path.dirname(p)===p)break;}
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);let raw,mode;
 try{const a=fs.fstatSync(fd,{bigint:true});need(a.isFile()&&a.size>=0n&&a.size<=BigInt(cap),"bounded regular input");
  raw=Buffer.alloc(Number(a.size)+1);let n=0;
  while(n<raw.length){const k=fs.readSync(fd,raw,n,raw.length-n,null);if(!k)break;n+=k;}
  raw=raw.subarray(0,n);const b=fs.fstatSync(fd,{bigint:true}),c=fs.lstatSync(file,{bigint:true});
  for(const k of ["dev","ino","size","mtimeNs","ctimeNs","mode"])need(a[k]===b[k]&&b[k]===c[k],"stable complete input "+file);
  need(BigInt(raw.length)===a.size,"complete extent");mode=Number(a.mode&0o777n);
 }finally{fs.closeSync(fd);}
 if(expected)need(same(id(raw),pin(expected)),"whole fixed identity "+file);
 if(seen.has(file))need(seen.get(file).raw.equals(raw)&&seen.get(file).mode===mode,"repeated whole read");
 else seen.set(file,{raw,mode,identity:id(raw)});return raw;
}
function ascii(raw){need([...raw].every(x=>x<128),"exact ASCII data");return raw.toString("ascii");}
function splitTypes(s){if(s==="")return [];const r=s.split(",");need(r.every(t=>TYPES.has(t)),"known declaration types");return r;}
function parameters(s){if(s==="")return [];const r=s.split(",").map(t=>{const m=t.match(/^([A-Za-z_][A-Za-z0-9_]*):([A-Za-z][A-Za-z0-9_]*)$/);need(m&&TYPES.has(m[2]),"typed declaration");return {name:m[1],type:m[2]};});need(new Set(r.map(x=>x.name)).size===r.length,"unique parameter names");return r;}
function effects(s){const r=s===""?[]:s.split(",");need(r.every(x=>EFFECTS.has(x))&&new Set(r).size===r.length,"known unique effects");return r;}
function abi(f){return {parameters:f.params.map(x=>x.type),results:f.results,effects:f.effects};}

function bodyStatements(fn){
 let block=null,env=null,lineNumber=fn.firstLine+1,offset=fn.offset+fn.header.length;
 const blocks=[],calls=[];let declarations=0;
 for(const line of fn.text.slice(fn.header.length).split(/(?<=\n)/)){
  if(line==="end\n"){lineNumber++;offset+=line.length;continue;}
  const bm=line.match(/^block ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\)\n$/);
  if(bm){need(!blocks.some(b=>b.name===bm[1]),"unique block");const params=parameters(bm[2]);block=bm[1];env=new Map(params.map(x=>[x.name,x.type]));blocks.push({name:block,parameters:params,line:lineNumber});}
  else{
   need(block!==null&&line.startsWith("  "),"instruction in declared block");
   const m=line.match(/^  (.+) = (.*)\n$/);
   if(m){
    const lhs=m[1]==="_"?[]:parameters(m[1]);for(const v of lhs)need(!env.has(v.name),"block SSA declaration unique");
    if(m[2].startsWith("call(")){
     const cm=m[2].match(/^call\(([^()]*)\) (\{.*\})$/);need(cm,"complete call syntax");
     const attrs=JSON.parse(cm[2]);need(attrs&&typeof attrs==="object"&&!Array.isArray(attrs)&&same(Object.keys(attrs),["function"])&&typeof attrs.function==="string"&&IDENT.test(attrs.function),"exact call target attribute");
     const args=cm[1]===""?[]:cm[1].split(",");need(args.every(x=>IDENT.test(x)&&env.has(x)),"call operands declared in current block");
     calls.push({caller:fn.name,block,callee:attrs.function,args,argument_types:args.map(x=>env.get(x)),result_types:lhs.map(x=>x.type),result_variables:lhs.map(x=>x.name),line:lineNumber,byte_offset:offset,call_line:line});
    }else need(!m[2].includes("call(")&&!m[2].includes('"function"'),"no unparsed call expression");
    for(const v of lhs){env.set(v.name,v.type);declarations++;}
   }else need(!line.includes("call(")&&!line.includes('"function"'),"no unparsed call statement");
  }
  lineNumber++;offset+=line.length;
 }
 const entry=blocks.find(b=>b.name===fn.entry);need(entry&&same(entry.parameters.map(x=>x.type),fn.params.map(x=>x.type)),"entry block parameter ABI");
 need(calls.length===(fn.text.match(/ = call\(/g)||[]).length,"every function call accounted for");
 return {blocks,calls,typed_local_declarations:declarations};
}

function parseModule(row){
 const text=row.text;need(text.endsWith("\n")&&!text.includes("\r"),"whole LF-terminated source");
 const lines=text.split(/(?<=\n)/),functions=[],imports=[];let active=null,offset=0,firstLine=1,firstFunctionOffset=null;
 for(const line of lines){
  if(line==="")continue;
  if(line.startsWith("fn ")){
   need(active===null,"not nested function");
   const m=line.match(/^fn ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\) -> \(([^()]*)\) effects\(([^()]*)\) entry\(([A-Za-z_][A-Za-z0-9_]*)\)\n$/);
   need(m&&!functions.some(f=>f.name===m[1]),"complete unique function declaration");
   active={name:m[1],params:parameters(m[2]),results:splitTypes(m[3]),effects:effects(m[4]),entry:m[5],header:line,offset,firstLine};if(firstFunctionOffset===null)firstFunctionOffset=offset;
  }else if(line==="end\n"){
   need(active!==null,"matched end");active.text=text.slice(active.offset,offset+line.length);Object.assign(active,bodyStatements(active));functions.push(active);active=null;
  }else if(active===null){
   if(firstFunctionOffset!==null)need(line.trim()==="","only whitespace between functions");
   else if(line.startsWith("import ")){
    const m=line.match(/^import ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\) -> \(([^()]*)\) effects\(([^()]*)\)\n$/);need(m,"complete typed import");
    imports.push({name:m[1],params:splitTypes(m[2]).map((type,i)=>({name:"arg"+i,type})),results:splitTypes(m[3]),effects:effects(m[4])});
   }
  }
  offset+=line.length;firstLine++;
 }
 need(active===null&&firstFunctionOffset!==null&&functions.length>0,"complete function inventory");
 const header=lines[0];need(/^hia-asm\.v1 hepta\.hia\.program\.[A-Za-z0-9_.-]+ selfhost_elf\n$/.test(header),"complete HIA profile");
 const em=lines[1].match(/^exports\(([^()]*)\)\n$/);need(em,"explicit exports");
 const exports=em[1].split(",");need(exports.length&&exports.every(x=>IDENT.test(x))&&new Set(exports).size===exports.length,"unique exports");
 const by=new Map(functions.map(f=>[f.name,f]));need(exports.every(x=>by.has(x)),"exported definitions exist");
 need(new Set(imports.map(x=>x.name)).size===imports.length&&imports.every(x=>!by.has(x.name)),"imports disjoint from definitions");
 need(functions.reduce((n,f)=>n+f.calls.length,0)===(text.match(/ = call\(/g)||[]).length,"all module call instructions scanned");
 return {...row,header,preamble:text.slice(0,firstFunctionOffset),exports,imports,functions,by};
}
function rename(fn,name,callMap){
 need(IDENT.test(name),"renamed identifier");
 const targets=[...new Set(fn.calls.map(c=>c.callee))].sort();need(same(targets,Object.keys(callMap).sort()),"complete explicit reference map");
 let out=fn.text.replace(/^fn [A-Za-z_][A-Za-z0-9_]*\(/,"fn "+name+"(");
 out=out.replace(/\{"function":"([A-Za-z_][A-Za-z0-9_]*)"\}/g,(_a,t)=>{need(Object.hasOwn(callMap,t)&&IDENT.test(callMap[t]),"mapped target");return '{"function":"'+callMap[t]+'"}';});
 return out;
}
function legacyText(fn){return fn.calls.length?null:rename(fn,"LEGACY_SELECTOR",{});}

function scan(modules,contract,legacy,canonicalSelector,canonicalProvider){
 const kinds=new Map(),nodes=new Map(),exportsByName=new Map(),family=new Set(contract.family_paths),scope=new Set([...contract.family_paths,...contract.dependency_paths]);
 for(const m of modules.values())for(const f of m.functions){
  const key=m.path+"::"+f.name;nodes.set(key,{module:m,fn:f});
  let kind="other";
  if(legacyText(f)===legacy)kind="legacy_selector";
  else if(f.calls.length===0&&rename(f,"CANONICAL_FLS64",{})===canonicalProvider)kind="canonical_fls64";
  else if(f.calls.length===1&&rename(f,"CANONICAL_SELECTOR",{[f.calls[0].callee]:"CANONICAL_FLS64"})===canonicalSelector)kind="canonical_selector";
  kinds.set(key,kind);
  if(m.exports.includes(f.name)){if(!exportsByName.has(f.name))exportsByName.set(f.name,[]);exportsByName.get(f.name).push({module:m,fn:f});}
 }
 const edges=[],moduleRows=[],legacyDefinitions=[],referenceExports=[],pairs=[];
 for(const m of modules.values()){
  const functions=[];
  for(const f of m.functions){
   const from=m.path+"::"+f.name,kind=kinds.get(from),isExport=m.exports.includes(f.name);
   const desc={function:f.name,first_line:f.firstLine,byte_offset:f.offset,body:id(f.text),ABI:abi(f),exported:isExport,classification:kind,block_count:f.blocks.length,call_count:f.calls.length,typed_local_declarations:f.typed_local_declarations};
   functions.push(desc);
   if(kind==="legacy_selector"){
    const row={module:m.path,function:f.name,body:id(f.text),ABI:abi(f),exported:isExport};legacyDefinitions.push(row);if(isExport)referenceExports.push(row);
   }
   for(const call of f.calls){
    let target=m.by.get(call.callee),targetModule=m,imported=false;
    if(!target){
     const imp=m.imports.find(x=>x.name===call.callee);need(imp,"every call resolves locally or through a declared import");
     const matches=exportsByName.get(call.callee)||[];need(matches.length===1,"unique fixed explicit import provider");
     target=matches[0].fn;targetModule=matches[0].module;imported=true;need(same(abi(imp),abi(target)),"whole declared import signature equals provider");
    }
    need(same(call.argument_types,target.params.map(x=>x.type))&&same(call.result_types,target.results),"typed call parameter and result ABI");
    need(target.effects.every(e=>f.effects.includes(e)),"callee effects covered by caller declaration");
    const to=targetModule.path+"::"+target.name;
    edges.push({source_module:m.path,caller:f.name,block:call.block,line:call.line,byte_offset:call.byte_offset,
      call_line:call.call_line,arguments:call.args,argument_types:call.argument_types,result_types:call.result_types,
      callee_module:targetModule.path,callee:target.name,callee_classification:kinds.get(to),imported,
      caller_ABI:abi(f),callee_ABI:abi(target),caller_body:id(f.text),callee_body:id(target.text),
      typed_ABI_equal:true,declared_effects_covered:true,from,to});
    if(kind==="canonical_selector"){
     need(kinds.get(to)==="canonical_fls64","canonical selector uses exact canonical provider body");
     pairs.push({module:m.path,selector:f.name,selector_body:id(f.text),selector_ABI:abi(f),
       provider_module:targetModule.path,provider:target.name,provider_body:id(target.text),provider_ABI:abi(target),
       library_reference:m.role==="canonical_reference",selector_exported:isExport,
       provider_exported:targetModule.exports.includes(target.name),whole_bodies_equal_after_name_mapping:true});
    }
   }
  }
  moduleRows.push({path:m.path,role:m.role,source:id(m.text),header:m.header,exports:m.exports,imports:m.imports.map(x=>({name:x.name,ABI:abi(x)})),functions});
 }
 function reachable(seed){
  const reached=new Set(seed),queue=[...seed];for(let at=0;at<queue.length;at++)for(const e of edges)if(e.from===queue[at]&&!reached.has(e.to)){reached.add(e.to);queue.push(e.to);}return reached;
 }
 const familyRoots=[],scopeRoots=[],allScopeRoots=[];
 for(const [key,{module:m,fn:f}] of nodes)if(m.exports.includes(f.name)&&scope.has(m.path)){
  allScopeRoots.push(key);
  if(kinds.get(key)!=="legacy_selector"){scopeRoots.push(key);if(family.has(m.path))familyRoots.push(key);}
 }
 const familyReach=reachable(familyRoots),scopeReach=reachable(scopeRoots),allReach=reachable(allScopeRoots);
 for(const e of edges){e.family_nonlegacy_export_reachable=familyReach.has(e.from);e.scope_nonlegacy_export_reachable=scopeReach.has(e.from);}
 for(const e of referenceExports)e.incoming_in_scope_call_sites=edges.filter(c=>c.to===e.module+"::"+e.function&&scope.has(c.source_module)).length;
 const legacyEdges=edges.filter(e=>e.callee_classification==="legacy_selector"&&scope.has(e.source_module));
 return {module_rows:moduleRows,all_call_edges:edges,legacy_definitions:legacyDefinitions,
  legacy_reference_exports:referenceExports,canonical_pairs:pairs,
  family_nonlegacy_export_roots:familyRoots,scope_nonlegacy_export_roots:scopeRoots,
  family_nonlegacy_reachable_functions:[...familyReach].sort(),scope_nonlegacy_reachable_functions:[...scopeReach].sort(),
  legacy_functions_reachable_when_reference_exports_are_roots:legacyDefinitions.filter(x=>allReach.has(x.module+"::"+x.function)),
  legacy_call_sites:legacyEdges,counts:{modules:modules.size,functions:nodes.size,all_call_edges:edges.length,
   family_legacy_definitions:legacyDefinitions.filter(x=>family.has(x.module)).length,
   dependency_legacy_definitions:legacyDefinitions.filter(x=>!family.has(x.module)&&scope.has(x.module)).length,
   legacy_reference_exports:referenceExports.length,in_scope_legacy_call_sites:legacyEdges.length,
   family_product_legacy_call_sites:legacyEdges.filter(x=>x.family_nonlegacy_export_reachable).length,
   scope_product_legacy_call_sites:legacyEdges.filter(x=>x.scope_nonlegacy_export_reachable).length,
   family_canonical_pairs:pairs.filter(x=>family.has(x.module)).length,
   family_calls_to_canonical_selectors:edges.filter(x=>family.has(x.source_module)&&x.callee_classification==="canonical_selector").length,
   typed_call_ABI_checks:edges.length}};
}

function audit(contract,inputs,data){
 const baseline=new Map(),overlay=new Map();
 for(const row of contract.sources){
  const parsed=parseModule({...row,text:ascii(inputs.get(row.local_path))});
  if(row.role==="candidate_overlay")overlay.set(row.path,parsed);else baseline.set(row.path,parsed);
 }
 need(baseline.size===21&&overlay.size===9,"complete fixed source universe");
 const prior=JSON.parse(ascii(data.get("prior-observation.json"))).result;
 const authored=JSON.parse(ascii(data.get("authored-candidate-manifest.json")));
 const priorSourcePaths=prior.inputs.filter(x=>x.path.startsWith("src/")).map(x=>x.path).sort();
 need(same([...contract.family_paths,...contract.dependency_paths].sort(),priorSourcePaths),"complete prior scope source universe");
 need(same(contract.family_paths,[...prior.source_rows].map(x=>x.path)),"fixed sixteen family paths");
 for(const row of prior.inputs.filter(x=>x.path.startsWith("src/")))need(same(id(baseline.get(row.path).text),pin(row)),"prior scope complete baseline source");
 need(authored.modules.length===9&&same(authored.modules.map(x=>x.path).sort(),[...overlay.keys()].sort()),"complete exact authored overlay");
 const reference=baseline.get("src/x86_native_ready_claim.hepta").by.get("f1");
 const legacy=legacyText(reference);need(legacy!==null,"fixed complete legacy reference");
 const canonicalSource=baseline.get("src/x86_ready_choose_bit_scan.hepta.in"),providerSource=baseline.get("src/linux_bit_scan.hepta.in");
 const selector=canonicalSource.by.get("native_x86_ready_choose_bit_scan"),provider=providerSource.by.get("native_linux_fls64");
 const canonicalSelector=rename(selector,"CANONICAL_SELECTOR",{native_linux_fls64:"CANONICAL_FLS64"});
 const canonicalProvider=rename(provider,"CANONICAL_FLS64",{});
 need(same(abi(selector),{parameters:["u64","u64","u64"],results:["u64"],effects:["trap"]})
  &&same(abi(provider),{parameters:["u64"],results:["u32"],effects:["trap"]}),"exact canonical typed contracts");
 const before=scan(baseline,contract,legacy,canonicalSelector,canonicalProvider);
 const afterModules=new Map(baseline),changes=[];
 for(const row of authored.modules){
  const old=baseline.get(row.path),next=overlay.get(row.path);
  need(old&&next&&same(id(old.text),pin(row.original))&&same(id(next.text),pin(row)),"whole authored before/after identities");
  need(old.header===next.header&&old.preamble===next.preamble&&same(old.exports,next.exports),"complete public preamble and exports preserved");
  const targets=row.changed_functions;
  need(new Set(targets.map(x=>x.function)).size===targets.length,"one selected site per changed function");
  const expectedOrder=old.functions.map(x=>x.name).concat(row.appended_pair);
  need(same(next.functions.map(x=>x.name),expectedOrder),"complete old function order plus declared suffix");
  let inverse=next.text;
  const changed=[];
  for(const target of targets){
   const a=old.by.get(target.function),b=next.by.get(target.function);need(a&&b,"whole selected caller bodies");
   const sites=a.calls.filter(c=>c.block===target.block&&c.callee===target.old_selector);
   need(sites.length===1,"unique original selected site");
   const call=sites[0],replacement=call.call_line.replace('"function":"'+target.old_selector+'"','"function":"f38"');
   need(replacement!==call.call_line&&a.text.split(call.call_line).length===2
     &&a.text.replace(call.call_line,replacement)===b.text,"only one complete call target field changed");
   need(legacyText(old.by.get(target.old_selector))===legacy
    &&same(abi(old.by.get(target.old_selector)),abi(next.by.get("f38"))),"old and canonical call ABI equal");
   need(inverse.split(b.text).length===2,"unique inverse full caller");
   inverse=inverse.replace(b.text,a.text);
   changed.push({function:a.name,block:call.block,from:call.callee,to:"f38",
    before:id(a.text),after:id(b.text),before_line:call.call_line,after_line:replacement,
    arguments:call.args,argument_types:call.argument_types,result_types:call.result_types,
    caller_ABI:abi(a),whole_caller_inverse_equal:true,all_other_caller_bytes_preserved:true});
  }
  const changedNames=new Set(targets.map(x=>x.function));
  for(const f of old.functions)if(!changedNames.has(f.name))need(next.by.get(f.name).text===f.text,"every other complete original function unchanged");
  if(row.appended_pair.length){
   need(same(row.appended_pair,["f38","f39"]),"only exact two private additions");
   const suffix=next.by.get("f38").text+next.by.get("f39").text;
   need(inverse.endsWith(suffix),"exact complete added suffix");inverse=inverse.slice(0,-suffix.length);
  }
  need(inverse===old.text,"complete source inverse reconstructs exact baseline");
  afterModules.set(row.path,{...next,role:"family_candidate_overlay"});
  changes.push({path:row.path,before:id(old.text),after:id(next.text),changed_call_sites:changed,
    appended_private_pair:row.appended_pair,whole_source_inverse_equal:true,all_original_function_headers_preserved:true});
 }
 const oldSiteKey=x=>[x.source_module||x.path,x.caller||x.function,x.block,x.callee].join("::");
 const freshKeys=before.legacy_call_sites.filter(x=>contract.family_paths.includes(x.source_module)).map(oldSiteKey).sort();
 const priorKeys=prior.source_rows.flatMap(r=>r.call_sites.map(c=>oldSiteKey({...c,path:r.path}))).sort();
 need(same(freshKeys,priorKeys)&&freshKeys.length===23,"all 23 original residual sites independently rediscovered");
 need(changes.reduce((n,r)=>n+r.changed_call_sites.length,0)===23,"exact 23 target changes");
 const after=scan(afterModules,contract,legacy,canonicalSelector,canonicalProvider);
 need(before.counts.family_legacy_definitions===38&&after.counts.family_legacy_definitions===38,"all 38 complete legacy definitions retained");
 need(after.counts.family_canonical_pairs===15,"fifteen complete canonical private pairs in the family");
 const kernelPairs=after.canonical_pairs.filter(p=>contract.family_paths.includes(p.module));
 need(kernelPairs.every(p=>!p.selector_exported&&!p.provider_exported&&p.module===p.provider_module),"all fifteen canonical pairs remain private and local");
 const referenceRows=after.legacy_reference_exports;
 need(referenceRows.length===3&&same(referenceRows.map(x=>x.module+"::"+x.function).sort(),
  ["src/x86_native_ready_bitmap.hepta::f0","src/x86_native_ready_claim.hepta::f1","src/x86_native_ready_exchange.hepta::f1"].sort()),"three exact retained public reference exports");
 return {schema:"heptakernel.ready-family-final-source-closure.v1",
  status:after.counts.in_scope_legacy_call_sites===0?"FINAL_FIXED_SCOPE_INTERNAL_LEGACY_CALL_SITES_CLOSED":"FINAL_FIXED_SCOPE_HAS_REMAINING_LEGACY_CALL_SITES",
  source_snapshot:contract.source_snapshot,scope_READY:contract.scope_READY_git_blob,candidate_manifest:contract.candidate_manifest_git_blob,
  source_scope:{family_paths:contract.family_paths,composition_dependency_paths:contract.dependency_paths,canonical_reference_paths:contract.canonical_reference_paths,
   baseline_source_files:21,candidate_overlay_files:9,full_repository_caller_scan:false},
  canonical_bindings:{selector_source:pin(canonicalSource),provider_source:pin(providerSource),selector_function:id(selector.text),provider_function:id(provider.text),
   selector_ABI:abi(selector),provider_ABI:abi(provider),selector_name_normalized_body:id(canonicalSelector),provider_name_normalized_body:id(canonicalProvider)},
  complete_legacy_reference_body:id(reference.text),normalized_legacy_body:id(legacy),
  baseline:before,candidate_overlay:after,complete_source_change_relations:changes,
  source_only_qualification:{new_data_audit:true,old_method_calls:0,existing_helper_calls:0,HIA_evaluations:0,compiler_calls:0,native_calls:0,guest_calls:0,
   source_files_modified:0,ref_writes:0,runtime_qualified:false,full_linux_rewrite_complete:false},
  limitations:["This closes source-internal selector call sites only inside the complete frozen family and named dependency universe.",
   "The three retained exported legacy reference functions remain callable by external users; external runtime use outside this source universe was not surveyed.",
   "Function-call reachability is a conservative static graph from explicit exports, not observed execution or path feasibility.",
   "The audit checks declared call argument/result types and callee effect coverage; it is not a full HIA verifier or evaluator.",
   "Whole canonical bodies match the fixed ordinary-library sources after explicit name mapping; machine semantics and runtime behavior are separate qualifications."]};
}

function main(){
 const methodPath=path.join(ROOT,"audit-ready-family.mjs"),methodRaw=read(methodPath);
 const contractRaw=read(path.join(ROOT,"input-contract.json"),CONTRACT_PIN),contract=JSON.parse(ascii(contractRaw));
 need(contract.schema==="heptakernel.ready-family-final-scope-inputs.v1"&&contract.source_snapshot==="b023b3b7283573add5509332015da4d2c583e63d","fixed snapshot contract");
 const inputs=new Map(),data=new Map();
 for(const row of contract.sources){
  need(row.local_path.split("/").every(x=>/^[A-Za-z0-9_.-]+$/.test(x)&&x!=="."&&x!==".."),"fixed input path");
  need(!inputs.has(row.local_path),"unique source path");inputs.set(row.local_path,read(path.join(ROOT,row.local_path),row));
 }
 for(const row of contract.data_files)data.set(row.local_path,read(path.join(ROOT,row.local_path),row));
 need(inputs.size===30&&data.size===3&&[...inputs.values()].reduce((n,b)=>n+b.length,0)===1257912,"whole thirty-source inventory");
 const sr=JSON.parse(ascii(data.get("scope-ready.json")));
 need(id(data.get("scope-ready.json")).git_blob===contract.scope_READY_git_blob&&sr.observed.source_files===16&&sr.observed.composition_dependencies===3,"original scope universe");
 need(id(data.get("authored-candidate-manifest.json")).git_blob===contract.candidate_manifest_git_blob,"authored candidate manifest");
 const result=audit(contract,inputs,data);
 for(const [file,prior] of [...seen])need(read(file).equals(prior.raw),"all complete input postreads");
 result.method=id(methodRaw);result.input_contract=id(contractRaw);
 result.complete_input_inventory=[...seen].map(([file,row])=>({path:path.relative(ROOT,file),mode:row.mode.toString(8).padStart(4,"0"),...row.identity}));
 result.complete_input_file_count=seen.size;result.complete_input_bytes=[...seen.values()].reduce((n,x)=>n+x.raw.length,0);result.all_complete_input_postreads_equal=true;
 const out=path.join(ROOT,"audit-result.json"),raw=Buffer.from(JSON.stringify(result,null,2)+"\n","ascii");
 need(raw.length<=4<<20,"bounded full result");const fd=fs.openSync(out,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
 try{let off=0;while(off<raw.length){const n=fs.writeSync(fd,raw,off,raw.length-off,null);need(n>0,"complete write");off+=n;}fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 need(fs.readFileSync(out).equals(raw),"result whole readback");const c=result.candidate_overlay.counts;
 console.log(JSON.stringify({status:result.status,result:id(raw),baseline_legacy_calls:result.baseline.counts.in_scope_legacy_call_sites,remaining_legacy_calls:c.in_scope_legacy_call_sites,retained_legacy_definitions:c.family_legacy_definitions,retained_public_reference_exports:c.legacy_reference_exports,canonical_private_pairs:c.family_canonical_pairs,all_call_edges:c.all_call_edges,all_function_definitions:c.functions,compiler_calls:0,native_or_guest_calls:0}));
}
main();
