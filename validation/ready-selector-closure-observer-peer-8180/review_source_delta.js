// SPDX-License-Identifier: MIT
// Exact source delta data checker; no project functions are invoked.
function checkObserverSourceDelta(base,next,relationText,H){
 const id=s=>H.identityData(H.utf8Data(s)),rel=JSON.parse(relationText),need=(v,m)=>{if(!v)throw Error(m);};
 need(id(base).git_blob==="627578352368a4fd7f0323ce3b5db314c467f3b7","fixed base");
 need(id(next).git_blob==="1d7643b0031e3201acf72a01cdaa7f955f489da5","fixed current");
 need(id(relationText).git_blob==="18ac7d7df3de47219ab08ce6c93f5b0e16607869","fixed relation");
 let s=base;const performed=[];
 for(const [ordinal,e] of rel.edits.entries()){
  const offset=s.indexOf(e.before);need(offset>=0&&s.indexOf(e.before,offset+1)<0,"unique before");
  performed.push({ordinal:ordinal+1,offset,...e});
  s=s.slice(0,offset)+e.after+s.slice(offset+e.before.length);
 }
 need(s===next,"whole forward equality");
 for(const e of [...performed].reverse()){
  need(s.slice(e.offset,e.offset+e.after.length)===e.after,"inverse slice");
  s=s.slice(0,e.offset)+e.before+s.slice(e.offset+e.after.length);
 }
 need(s===base,"whole inverse equality");
 const fns=text=>{const a=[...text.matchAll(/^def (\w+)\(/gm)];return Object.fromEntries(a.map((m,i)=>[m[1],text.slice(m.index,i+1<a.length?a[i+1].index:text.indexOf('\nif __name__',m.index))]));};
 const a=fns(base),b=fns(next),changed=[],same=[];
 need(JSON.stringify(Object.keys(a))===JSON.stringify(Object.keys(b)),"same function set");
 for(const n of Object.keys(a))(a[n]===b[n]?same:changed).push(n);
 need(JSON.stringify(changed)===JSON.stringify(["inspect_elf","load_spec","main"])&&same.length===10,"fixed function delta");
 return {schema:"heptakernel.ready-closure-observer-independent-source-delta.v1",status:"PASS_SOURCE_DELTA_ONLY",base:id(base),current:id(next),relation:id(relationText),edit_count:performed.length,full_forward_equal:true,full_inverse_equal:true,changed_functions:changed,unchanged_functions:same,functions:Object.fromEntries(Object.entries(b).map(([n,t])=>[n,id(t)])),observer_runs:0,compiler_calls:0,object_execution:0,native_calls:0,guest_boots:0,ref_updates:0};
}
