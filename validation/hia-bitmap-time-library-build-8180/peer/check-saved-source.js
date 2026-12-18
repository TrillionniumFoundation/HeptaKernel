function reviewBitmapTimeOrdinarySource(i, identity, binaryIdentity) {
"use strict";
const need=(v,m)=>{if(!v)throw Error(m);},json=x=>JSON.stringify(x,null,2)+"\n";
const same=(a,b,m)=>need(JSON.stringify(a)===JSON.stringify(b),m);
const ident=(a,b,m)=>{for(const k of ["bytes","sha256","git_blob"])if(k in b)need(a[k]===b[k],m+":"+k);};
function replace(s,a,b,label){const at=s.indexOf(a);need(a.length&&at>=0&&s.indexOf(a,at+1)<0,label);return s.slice(0,at)+b+s.slice(at+a.length);}
function relation(base,next,raw,n,label){
 const r=JSON.parse(raw);ident(identity(base),r.parent,label+" parent");ident(identity(next),r.candidate,label+" result");need(r.contexts.length===n,label+" count");let f=base,b=next;
 for(const c of r.contexts)f=replace(f,c.before,c.after,label+" forward unique");
 for(const c of [...r.contexts].reverse())b=replace(b,c.after,c.before,label+" inverse unique");
 need(f===next&&b===base,label+" whole relation");
}
relation(i.parent_builder,i.builder,i.builder_relation,2,"builder");
relation(i.parent_fixture,i.fixture,i.fixture_relation,11,"fixture");
const m=JSON.parse(i.manifest),r=JSON.parse(i.request),rr=JSON.parse(i.request_relation),old=JSON.parse(i.parent_request),plan=JSON.parse(i.plan);
function fields(text,reverse){
 const a=JSON.parse(text);for(const c of rr.changed_top_level_fields){const p=reverse?c.before_exists:c.after_exists;if(p)a[c.key]=reverse?c.before:c.after;else delete a[c.key];}
 return json(Object.fromEntries((reverse?rr.parent_key_order:rr.candidate_key_order).map(k=>[k,a[k]])));
}
need(rr.changed_top_level_fields.length===19&&fields(i.request,true)===i.parent_request&&fields(i.parent_request,false)===i.request,"nineteen whole request fields forward/inverse");
same(r.general_product_bounds,old.general_product_bounds,"ten/twenty product caps");same(r.per_child_limits,old.per_child_limits,"unchanged original child limits");
const ids=["bitmap-initialize","bitmap-empty-full","bitmap-range-packed","bitmap-copy-complement-packed","bitmap-shift-inplace-packed","bitmap-logic-inplace-words","time-predicates","find-bit"];
same(m.components.map(x=>x.id),ids,"exact eight entries");
const requested=ids.slice(0,7),resolved=[ids[0],ids[7],...ids.slice(1,7)];
same(r.requested,requested,"only seven targets");same(r.resolved,resolved,"eight dependency closure");
const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function decode(s){
 need(s.endsWith("\n")&&s.indexOf("\n")===s.length-1,"canonical Base64 LF");const t=s.slice(0,-1);
 need(t.length%4===0&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(t),"canonical Base64 chars");
 const a=[];for(let p=0;p<t.length;p+=4){const d=[...t.slice(p,p+4)].map(c=>c==="="?0:alphabet.indexOf(c));a.push((d[0]<<2)|(d[1]>>4));if(t[p+2]!=="=")a.push(((d[1]&15)<<4)|(d[2]>>2));if(t[p+3]!=="=")a.push(((d[2]&3)<<6)|d[3]);}
 let out="";for(let p=0;p<a.length;p+=3){const x=a[p],y=a[p+1]||0,z=a[p+2]||0;out+=alphabet[x>>2]+alphabet[((x&3)<<4)|(y>>4)]+(p+1<a.length?alphabet[((y&15)<<2)|(z>>6)]:"=")+(p+2<a.length?alphabet[z&63]:"=");}
 need(out+"\n"===s,"whole Base64 equality");return Uint8Array.from(a);
}
const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0)),types={u64:1,u32:3,bool:5,readbuf:6,mutbuf:7},effects={alloc:1,read:2,write:4,trap:8};
const effectCode=s=>s?s.split(",").reduce((a,x)=>{need(Object.hasOwn(effects,x),"known effect");return a|effects[x];},0):0;
function sourceInterface(source,row){
 ident(identity(source),row.source,"complete source "+row.id);need(identity(source).git_blob===row.evidence.source_git_blob,"source Git");
 const names=source.split("\n")[1].match(/^exports\((.*)\)$/)[1].split(",");same(names,row.exports.map(x=>x.name),"source export order");
 const defs=new Map(Array.from(source.matchAll(/^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(\w+\)$/gm),x=>[x[1],{name:x[1],parameters:x[2]?x[2].split(",").map(p=>types[p.split(":")[1]]):[],result:types[x[3]],effects:effectCode(x[4]),call_sites:0}]));
 const ex=names.map(n=>{need(defs.has(n),"export definition");return defs.get(n);});same(ex,row.exports,"all export types/effects");
 const im=Array.from(source.matchAll(/^import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)$/gm),x=>({name:x[1],parameters:x[2]?x[2].split(",").map(p=>types[p]):[],result:types[x[3]],effects:effectCode(x[4]),call_sites:source.split('{"function":"'+x[1]+'"}').length-1}));
 same(im,(row.imports||[]).map(({provider,contract,...x})=>x),"source imports and external calls");return {exports:ex,imports:im};
}
function metadata(ex,im){
 const out=Array.from(ascii("HIALVW01"));function q(n){n=BigInt(n);for(let j=0;j<8;j++){out.push(Number(n&255n));n>>=8n;}}
 q(1);q(ex.length+im.length);q(320);
 [...ex,...im].forEach((e,n)=>{q(n<ex.length?2:1);q(e.name.length);q(e.parameters.length);q(e.result);q(e.effects);
  for(let k=0;k<16;k++)q(e.parameters[k]||0);for(let k=0;k<128;k++)out.push(k<e.name.length?e.name.charCodeAt(k):0);q(n+2);q(e.call_sites);q(1);
 });return Uint8Array.from(out);
}
function frame(row,material) {
 const iface=sourceInterface(material.source,row),ex=iface.exports,im=iface.imports,all=[...ex,...im],a=decode(material.b64),d=new DataView(a.buffer);
 ident(identity(material.b64),i.fixture_pins["object_"+row.id],"object transport");ident(identity(material.source),i.fixture_pins["source_"+row.id],"source transport");
 ident(binaryIdentity(a),row.expected_object,"whole original object");need(binaryIdentity(a).git_blob===row.evidence.expected_object_git_blob,"object Git");
 const align=n=>Math.ceil(n/8)*8,q=o=>Number(d.getBigUint64(o,true)),sh=q(40);need(Number.isSafeInteger(sh)&&sh+512===a.length,"complete section table");
 const text=a.slice(64,64+row.expected_text.bytes);ident(binaryIdentity(text),row.expected_text,"entire text");need(binaryIdentity(text).git_blob===row.evidence.expected_text_git_blob,"text Git");
 const sym=align(64+text.length),symLen=(2+all.length)*24,str=ascii("\0"+all.map(e=>e.name+"\0").join("")),names=ascii("\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0");
 const strAt=sym+symLen,namesAt=strAt+str.length,stackAt=namesAt+names.length,relaAt=align(stackAt),rels=row.expected_relocations||[],metaAt=relaAt+24*rels.length,meta=metadata(ex,im),end=metaAt+meta.length;
 need(end===sh&&end+512===a.length,"complete section extents");
 const expected=new Uint8Array(a.length),v=new DataView(expected.buffer),p16=(o,n)=>v.setUint16(o,n,true),p32=(o,n)=>v.setUint32(o,n,true),p64=(o,n)=>v.setBigUint64(o,BigInt(n),true);
 expected.set([127,69,76,70,2,1,1]);p16(16,1);p16(18,62);p32(20,1);p64(40,end);p16(52,64);p16(58,64);p16(60,8);p16(62,4);
 expected.set(text,64);expected.set(str,strAt);expected.set(names,namesAt);expected.set(meta,metaAt);
 expected[sym+28]=3;p16(sym+30,1);
 let nameOffset=1;const spans=[];
 all.forEach((e,n)=>{
  const pos=sym+(n+2)*24;p32(pos,nameOffset);nameOffset+=e.name.length+1;expected[pos+4]=18;p16(pos+6,n<ex.length?1:0);
  if(n<ex.length){const offset=q(pos+8),bytes=q(pos+16);need(Number.isSafeInteger(offset)&&Number.isSafeInteger(bytes)&&bytes>0&&offset+bytes<=text.length,"export span");p64(pos+8,offset);p64(pos+16,bytes);spans.push({name:e.name,offset,bytes});}
 });
 const sorted=[...spans].sort((a,b)=>a.offset-b.offset);need(sorted.every((x,n)=>!n||sorted[n-1].offset+sorted[n-1].bytes<=x.offset),"disjoint exports");
 const importedIndices=Object.fromEntries(im.map((e,n)=>[e.name,ex.length+n+2])),tallies=Object.fromEntries(im.map(e=>[e.name,0]));let previousEnd=0;
 rels.forEach((r,n)=>{
  need(Object.hasOwn(importedIndices,r.import)&&r.type===4&&r.addend===-4&&Number.isInteger(r.offset)&&r.offset>0&&r.offset>=previousEnd&&r.offset+4<=text.length,"typed disjoint PLT32 patch");
  previousEnd=r.offset+4;need(text[r.offset-1]===232&&text.slice(r.offset,r.offset+4).every(b=>b===0),"CALL zero displacement");
  const at=relaAt+n*24;p64(at,r.offset);p64(at+8,(BigInt(importedIndices[r.import])<<32n)|4n);v.setBigInt64(at+16,-4n,true);tallies[r.import]++;
 });
 im.forEach(x=>need(tallies[x.name]===x.call_sites,"per-import relocation count"));
 const sections=[
  [0,0,0,0,0,0,0,0,0,0],[1,1,6,0,64,text.length,0,0,16,0],
  [7,2,0,0,sym,symLen,3,2,8,24],[15,3,0,0,strAt,str.length,0,0,1,0],
  [23,3,0,0,namesAt,names.length,0,0,1,0],[33,1,0,0,stackAt,0,0,0,1,0],
  [49,4,0,0,relaAt,24*rels.length,2,1,8,24],[60,1,0,0,metaAt,meta.length,0,0,8,0]
 ];
 sections.forEach((s,n)=>{const o=end+n*64;p32(o,s[0]);p32(o+4,s[1]);for(let k=2;k<6;k++)p64(o+8+(k-2)*8,s[k]);p32(o+40,s[6]);p32(o+44,s[7]);p64(o+48,s[8]);p64(o+56,s[9]);});
 need(a.every((b,n)=>b===expected[n]),"every ELF byte: headers/text/padding/tables/metadata/relocations");
 ident(binaryIdentity(meta),row.expected_metadata,"metadata identity");need(binaryIdentity(meta).git_blob===row.evidence.expected_metadata_git_blob,"metadata Git");
 return {id:row.id,source:identity(material.source),object:binaryIdentity(a),text:binaryIdentity(text),metadata:binaryIdentity(meta),exports:ex,export_spans:spans,imports:im,relocations:rels,whole_ELF_all_bytes_equal:true,metadata_from_source_declarations:true};
}
const components=m.components.map(row=>frame(row,i.materials[row.id]));
const owners=new Map();for(const row of m.components)for(const e of row.exports){need(!owners.has(e.name),"unique owner");owners.set(e.name,{component:row.id,signature:e});}
const graph={};for(const row of m.components){graph[row.id]=[];for(const im of row.imports||[]){
 const own=owners.get(im.name);need(own&&own.component===im.provider&&im.contract===1,"exact provider");
 same([im.name,im.parameters,im.result,im.effects,im.contract],[own.signature.name,own.signature.parameters,own.signature.result,own.signature.effects,1],"typed provider match");
 if(!graph[row.id].includes(im.provider))graph[row.id].push(im.provider);
}}
const closure=[],states={};function visit(id){need(states[id]!==1,"no cycle");if(states[id]===2)return;states[id]=1;graph[id].forEach(visit);states[id]=2;closure.push(id);}requested.forEach(visit);
same(closure,resolved,"independent seven-target closure");need(Object.values(graph).flat().length===1&&graph["bitmap-empty-full"][0]==="find-bit","single provider edge");
const time=i.materials["time-predicates"].source,allowed=new Set(["const","int.sub.wrap","bit.and","compare.ne","compare.eq","bool.and"]);
for(const x of time.matchAll(/^\s+\w+:\w+ = ([\w.]+)\(/gm))need(allowed.has(x[1]),"pure time operators");
need(!time.includes("buffer.")&&!time.includes("call(")&&!time.includes(".checked"),"pure predicate has no memory/call/checked operation");
const positive=["eight-entry-qualified-inventory","only-two-builder-admission-lines-change","primary-default-Make-and-caps-unchanged","seven-targets-resolve-eight-with-provider","supplemental-all-resolves-eight-in-memory","empty-full-alone-includes-find-bit","shared-explicit-provider-is-deduplicated",...ids.map(id=>"canonical-whole-"+id),"CLI-list-eight-without-build","CLI-select-seven-resolve-eight-intercepted"];
const negative=[...["false","true"].map(x=>"reject-Python-bool-result-"+x),...["false","true"].map(x=>"reject-Python-bool-effects-"+x),...[0,2,4,6,7].map(x=>"reject-unknown-result-code-"+x),...[1,2,4,6,16].map(x=>"reject-unknown-effect-mask-"+x),...Array.from(i.fixture.matchAll(/^\s+negative\("([^"]+)",/gm),x=>x[1])];
need(positive.length===17&&negative.length===34&&new Set([...positive,...negative]).size===51,"independent fixture counts");
same(plan.cases,[...positive.map(name=>({name,result:"EXPECTED_ACCEPTANCE"})),...negative.map(name=>({name,result:"EXPECTED_REJECTION"}))],"complete fixture case plan");
need(i.fixture.includes("lambda identifier=identifier")&&i.fixture.includes("lambda value=value"),"loop closures bind current value");
need(i.fixture.indexOf("subprocess.Popen = forbidden_popen")<i.fixture.indexOf("spec.loader.exec_module(module)")&&i.fixture.includes('check(report["Popen_attempts"] == 0'),"Popen denied before import");
for(const s of ['type(row["result"]) is int','type(row["effects"]) is int','type(row["contract"]) is int','type(row["call_sites"]) is int','type(x) is int'])need(i.builder.includes(s),"Python bool integer guard preserved");
const controls=[["time-predicates","result",3],["time-predicates","effects",8],["bitmap-empty-full","result",3],["bitmap-logic-inplace-words","effects",12],["bitmap-initialize","effects",0]].map(([id,key,value])=>{
 const row=m.components.find(x=>x.id===id),copy=JSON.parse(JSON.stringify(row.exports));copy[0][key]=value;
 need(binaryIdentity(metadata(copy,row.imports||[])).sha256!==row.expected_metadata.sha256,"wrong complete metadata differs");return{id,key,value,rejected_by_complete_metadata_equality:true};
});
need(r.requests.length===2&&r.requests[0].planned_cases===51&&r.requests[0].planned_Popen_attempts===0&&r.requests[1].planned_HIA_compiler_calls===16,"bounded two-step request");
for(const q of r.requests)need(q.argv.join(" ")===q.cmd&&q.argv.every(x=>/^[A-Za-z0-9_./,=:+-]+$/.test(x))&&q.shell==="/usr/bin/bash"&&q.login===false,"exact shell-safe command");
need(r.requests[1].argv.includes("HIA_LIBRARY_COMPONENTS="+requested.join(","))&&r.requests[1].argv.includes("HIA_LIBRARY_MANIFEST="+r.task_root+"/repo/compatibility/hia-bitmap-time-library-components.json"),"explicit supplemental-only Make");
need(r.primary_component_compiler_calls===0&&r.selected_generic_calls===0&&!r.supplemental_all_execution_requested&&!r.new_native_qualification_added,"no old inventory/native execution");
ident(identity(i.builder),r.builder,"request builder");ident(identity(i.fixture),r.fixture,"request fixture");ident(identity(i.manifest),r.supplemental_manifest,"request manifest");
const totals={objects:components.length,object_bytes:components.reduce((a,x)=>a+x.object.bytes,0),text_bytes:components.reduce((a,x)=>a+x.text.bytes,0),metadata_bytes:components.reduce((a,x)=>a+x.metadata.bytes,0),exports:components.reduce((a,x)=>a+x.exports.length,0),imports:components.reduce((a,x)=>a+x.imports.length,0),relocations:components.reduce((a,x)=>a+x.relocations.length,0)};
same(totals,{objects:8,object_bytes:50016,text_bytes:32945,metadata_bytes:9856,exports:28,imports:2,relocations:2},"all selected totals");
return {schema:"hia-bitmap-time-eight-independent-source-peer-v1",status:"PASS_COMPLETE_SAVED_BYTES_AND_STATIC_SOURCE_REQUEST_REVIEW",manifest:identity(i.manifest),fixture:identity(i.fixture),request:identity(i.request),builder:identity(i.builder),
 relationships:{builder_contexts:2,fixture_contexts:11,request_fields:19,whole_forward_inverse:true},components,totals,dependency_graph:graph,requested,resolved,
 fixture_cases:{acceptances:positive,rejections:negative,total:51,metadata_negative_controls:controls,actual_fixture_runs:0},
 source_findings:["All28 source export declarations and both imports match manifest types/effects and every metadata byte.","Two consumer CALL relocations bind the complete read-view/u64 provider signatures with symbols4/5, PLT32 type4 and addend-4.","All11 time predicates use bool result5/effects0 and only pure arithmetic/boolean operations; exact Python integer guards remain intact.","Seven explicit targets add find-bit once, resolve eight components and leave primary/scalar manifests unselected."],
 limitations:["Source and saved bytes only: no candidate builder, fixture, compiler, GCC, native or guest executed.","Prior finite native qualifications remain documentary evidence; this review does not rerun their campaigns or grant broader raw-pointer, ILP32 or kernel-runtime equivalence.","Current host/physical admission and future genuine command terminals are separate ROOT responsibilities."],
 new_candidate_calls:0,ref_updates:0};
}
